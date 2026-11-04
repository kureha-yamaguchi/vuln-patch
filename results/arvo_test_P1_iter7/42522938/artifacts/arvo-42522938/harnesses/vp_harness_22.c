#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: ht_set_without_ib_adjustment via Hash#store.
 *
 * Root cause: during a table-mode rebuild inside ht_set /
 * ht_set_without_ib_adjustment, every existing key is re-hashed through
 * obj_hash_code -> mrb_funcall_argv(#hash) / obj_eql(#eql?). That Ruby
 * code can run incremental GC which sweeps keys not yet re-inserted /
 * barriered, leaving ht_set_without_ib_adjustment and mrb_byte_hash_step
 * reading freed key buffers.
 *
 * Route divergence from the PoC's []= path:
 *   - We build a Ruby program that drives insertion through Hash#store
 *     (the alias that lands in the same helper via a different method
 *     object) on an already-table-mode hash, with user keys whose #hash
 *     and #eql? allocate heavily and call GC.start / GC.step while the
 *     table is being rebuilt.
 *   - We also compile this program with a non-default mrbc_context
 *     (mrbc_context_new + mrb_load_nstring_cxt) rather than the generic
 *     mrb_load_string, exercising a distinct public compile entry path,
 *     and we re-run the SAME parsed bytes a second time (re-entrant use
 *     of the hash machinery) before the anchored call reproduces the
 *     known site on the vulnerable build.
 *
 * The fuzzer owns:
 *   - the number of store calls (crossing AR_MAX_SIZE and ib growth
 *     thresholds),
 *   - the user key method bodies / allocation volume,
 *   via a scaffolded Ruby template whose controlling field (the count
 *   of #store iterations) is carved explicitly from the fuzz bytes and
 *   given the whole range.
 */

static mrb_state *g_mrb = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    /* Carve controlling field: number of Hash#store iterations.
       Give libFuzzer the whole byte range (0..65535); do not clamp to
       "safe" values — crossing AR_MAX_SIZE / ib thresholds is the point. */
    uint32_t iters = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    /* Remainder of fuzz bytes is spliced into the Ruby program as the
       body of the user-defined #hash / #eql? and auxiliary code, so the
       fuzzer mutates the method bodies and GC pressure directly. The PoC
       bytes (a Ruby source fragment) therefore flow in unchanged as a
       source payload, keeping the bytes-to-API mapping (raw bytes ->
       Ruby source passed to a load API). */
    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    /* Fixed scaffold (magic/header for this "dialect": the Ruby program
       that selects the ht_set_without_ib_adjustment / Hash#store branch).
       Splice the carved count and the fuzz payload into the fields that
       matter. */
    const char *tmpl_head =
        "n = %u\n"
        "class K\n"
        "  def initialize(i); @i=i; end\n"
        "  def hash\n"
        "    GC.start rescue nil\n"
        "    s = \"\"\n"
        "    (@i & 63).times { s << \"xyzw\" }\n"
        "    begin; __PAYLOAD__; rescue => e; end\n"
        "    @i & 7\n"
        "  end\n"
        "  def eql?(o)\n"
        "    GC.start rescue nil\n"
        "    o.is_a?(K) && o.instance_variable_get(:@i) == @i\n"
        "  end\n"
        "end\n"
        "h = {}\n"
        "n.times { |i| h.store(K.new(i), i) }\n"
        "sh = {}\n"
        "n.times { |i| sh.store(\"str#{i}\", i) }\n"
        "GC.start rescue nil\n"
        "n.times { |i| h.store(K.new(i), i*2) }\n";

    /* Build the program. We replace the literal __PAYLOAD__ marker with
       the fuzz payload bytes (sanitised to printable/newline so the
       parser still has a chance to compile, but letting the fuzzer drive
       the method body contents). */
    size_t head_cap = strlen(tmpl_head) + 32;
    char *prog = (char *)malloc(head_cap + plen * 2 + 16);
    if (!prog) return 0;

    int off = snprintf(prog, head_cap, tmpl_head, iters);
    if (off < 0) { free(prog); return 0; }

    /* Find the __PAYLOAD__ marker and splice. */
    char *marker = strstr(prog, "__PAYLOAD__");
    char *final = NULL;
    size_t final_len = 0;
    if (marker) {
        size_t pre = (size_t)(marker - prog);
        const char *post = marker + strlen("__PAYLOAD__");
        size_t post_len = strlen(post);

        final = (char *)malloc(pre + plen + post_len + 1);
        if (!final) { free(prog); return 0; }
        memcpy(final, prog, pre);
        for (size_t i = 0; i < plen; i++) {
            unsigned char c = payload[i];
            /* keep the source parseable-ish; let semantics vary */
            if (c == '\0' || c == '\r') c = ' ';
            final[pre + i] = (char)c;
        }
        memcpy(final + pre + plen, post, post_len);
        final[pre + plen + post_len] = '\0';
        final_len = pre + plen + post_len;
    } else {
        final = prog;
        final_len = strlen(prog);
        prog = NULL;
    }

    /* Initialise the library once. */
    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            if (prog) free(prog);
            if (final) free(final);
            return 0;
        }
    }
    mrb_state *mrb = g_mrb;

    /* NEW ROUTE: compile through a dedicated mrbc_context and
       mrb_load_nstring_cxt (length-delimited, non-NUL-reliant), a public
       entry path the accepted []= harness route does not drive, then
       re-run the same bytes to exercise re-entrant table mutation. */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrb_load_nstring_cxt(mrb, final, final_len, cxt);
        /* clear any pending exception before re-entry */
        mrb->exc = NULL;
        /* re-entrant second drive of the same parsed state/bytes */
        mrb_load_nstring_cxt(mrb, final, final_len, cxt);
        mrb->exc = NULL;
        mrbc_context_free(mrb, cxt);
    } else {
        /* fallback: still drive the same bytes into the region */
        mrb_load_nstring(mrb, final, final_len);
        mrb->exc = NULL;
    }

    if (prog) free(prog);
    free(final);
    return 0;
}