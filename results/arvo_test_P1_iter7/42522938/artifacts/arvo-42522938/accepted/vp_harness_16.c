#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H8: drive the case/when (===) dispatch path (mrb_obj_ceqq), a parallel
 * caller of the re-entrant VM dispatch (mrb_funcall_argv -> mrb_funcall_with_block
 * -> mrb_run -> ... -> obj_hash_code -> mrb_str_hash_m -> mrb_byte_hash_step).
 *
 * Root cause: a key re-hashed through user code during a half-built hash
 * table rebuild can be swept by an incremental GC that the user code
 * (or === method, or hash-building inside it) triggers, leaving a freed
 * RString buffer that mrb_byte_hash_step then reads.
 *
 * Anchor: the fuzz bytes ARE the Ruby source body, same bytes->API mapping
 * as the reference harness (mrb_load_string of a NUL-terminated copy).
 *
 * Explore: we splice the fuzzer body into a scaffold that
 *   (a) defines classes with custom #=== that build/insert into Hashes
 *       while allocating and poking GC (reaching mrb_obj_ceqq's funcall loop),
 *   (b) runs a `case ... when <array of those objects>` so mrb_obj_ceqq
 *       iterates and dispatches === per element,
 * then runs the raw fuzzer body too so mutations can take any other route.
 *
 * New routes vs. the accepted set:
 *   - mrb_load_nstring_cxt driven with a real mrbc_context (compiler entry
 *     path with context) wrapping a case/when (===) program, and
 *   - the (===) dispatch program itself, which no accepted harness builds.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Carve a tiny control byte to vary the scaffold shape, then the rest
     * is the fuzzer-owned Ruby body (the anchor payload). */
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* NUL-terminated copy of the fuzzer body (never assume data is terminated). */
    char *body_cstr = (char *)malloc(body_len + 1);
    if (!body_cstr) return 0;
    if (body_len) memcpy(body_cstr, body, body_len);
    body_cstr[body_len] = '\0';

    /* Scaffold: establishes custom === methods that build hashes while
     * allocating and nudging GC, and a case/when that triggers mrb_obj_ceqq.
     * The fuzzer body is spliced into the === method and the case subject so
     * the fuzzer controls the element contents, number of keys, deletions,
     * and GC pressure that drive the table rebuild. */
    static const char *scaffold_pre =
        "GC.start rescue nil\n"
        "$h = {} rescue nil\n"
        "class CeqqProbe\n"
        "  def initialize(n); @n = n; end\n"
        "  def hash\n"
        "    (GC.start rescue nil)\n"
        "    (@n.to_s * 8).length\n"
        "  end\n"
        "  def eql?(o); false; end\n"
        "  def ===(o)\n"
        "    i = 0\n"
        "    while i < 64\n"
        "      k = (\"ceqqkey\" * 3) + i.to_s\n"
        "      ($h[k] = i) rescue nil\n"
        "      $h.delete(k) if (i & 7) == 0\n"
        "      (GC.start rescue nil) if (i & 15) == 0\n"
        "      i += 1\n"
        "    end\n"
        "    begin\n";
    static const char *scaffold_mid =
        "\n"
        "    rescue StandardError\n"
        "    end\n"
        "    @n == o\n"
        "  end\n"
        "end\n"
        "arr = []\n"
        "n = 0\n"
        "while n < 40\n"
        "  arr << CeqqProbe.new(n)\n"
        "  n += 1\n"
        "end\n"
        "subject = ";
    static const char *scaffold_post =
        "\n"
        "begin\n"
        "  case subject\n"
        "  when *arr\n"
        "    :matched\n"
        "  else\n"
        "    :nope\n"
        "  end\n"
        "rescue StandardError\n"
        "end\n";

    /* Choose the subject expression partly from fuzz control byte so the
     * (===) comparisons hit different value types (String keys, ints, etc.),
     * exercising obj_hash_code's String fast-path and default funcall branch. */
    const char *subject_expr;
    switch (mode & 3) {
        case 0:  subject_expr = "(\"ceqqkey\" * 3)\n"; break;
        case 1:  subject_expr = "37\n"; break;
        case 2:  subject_expr = "arr[0]\n"; break;
        default: subject_expr = "nil\n"; break;
    }

    size_t total = strlen(scaffold_pre) + body_len + strlen(scaffold_mid)
                 + strlen(subject_expr) + strlen(scaffold_post) + 1;
    char *program = (char *)malloc(total);
    if (!program) {
        free(body_cstr);
        return 0;
    }
    program[0] = '\0';
    strcat(program, scaffold_pre);
    strcat(program, body_cstr);           /* fuzzer body inside === */
    strcat(program, scaffold_mid);
    strcat(program, subject_expr);
    strcat(program, scaffold_post);

    /* Run the scaffolded case/when (===) program through the compiler-with-context
     * entry path (new route: mrb_load_nstring_cxt + mrbc_context). */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *cxt = mrbc_context_new(mrb);
            if (cxt) {
                mrb_load_nstring_cxt(mrb, program, strlen(program), cxt);
                mrbc_context_free(mrb, cxt);
            } else {
                mrb_load_nstring_cxt(mrb, program, strlen(program), NULL);
            }
            mrb_close(mrb);
        }
    }

    /* Also run the raw fuzzer body alone so mutations can explore any other
     * route (keeps the PoC a valid seed via the plain mrb_load_string path). */
    {
        mrb_state *mrb2 = mrb_open();
        if (mrb2) {
            mrb_load_string(mrb2, body_cstr);
            mrb_close(mrb2);
        }
    }

    free(program);
    free(body_cstr);
    return 0;
}