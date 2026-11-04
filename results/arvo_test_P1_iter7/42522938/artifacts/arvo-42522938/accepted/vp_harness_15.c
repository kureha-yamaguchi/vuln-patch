#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H7: const_get -> mrb_funcall_argv(const_missing) re-enters the VM during
 * table mutation / GC, same funcall-into-VM-during-rebuild root cause as the
 * recorded Hash#[]= crash.
 *
 * ANCHOR: feed the raw PoC bytes to mrb_load_string exactly like the reference
 * harness (same byte-to-API mapping, NUL-terminated copy, no prefix consumed),
 * so the seed PoC still crashes the vulnerable build at mrb_byte_hash_step.
 *
 * EXPLORE: additionally drive the same bytes through mrb_load_nstring (a public
 * entry point NOT used by any accepted harness) wrapped in a const_missing
 * override that mutates a Hash and forces incremental GC, so the fuzzer can
 * reach obj_hash_code via the constant-resolution path rather than Hash#[]=.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: exact reference-harness mapping ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) return 0;
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    /* ---- EXPLORE: const_get / const_missing route via mrb_load_nstring ---- */
    {
        /*
         * Build a container in the harness that forces the library into the
         * constant-resolution branch (const_get -> const_missing ->
         * mrb_funcall_argv) while a Hash rebuild is in progress and GC is
         * being driven incrementally. The fuzz bytes are spliced in as the
         * body of the const_missing handler and as additional source, so the
         * fuzzer varies the Ruby executed inside the re-entrant VM dispatch.
         */
        static const char prefix[] =
            "GC.start rescue nil\n"
            "$h = {} rescue nil\n"
            "class Object\n"
            "  def self.const_missing(name)\n"
            "    begin\n"
            "      i = 0\n"
            "      while i < 64\n"
            "        $h[(\"k\" * (i + 1))] = i\n"
            "        i += 1\n"
            "      end\n"
            "      GC.start\n";

        static const char middle[] =
            "\n"
            "    rescue => e\n"
            "    end\n"
            "    0\n"
            "  end\n"
            "end\n"
            "begin\n"
            "  k = {}\n"
            "  j = 0\n"
            "  while j < 40\n"
            "    k[UndefinedConstFromFuzz] = j rescue nil\n"
            "    j += 1\n"
            "  end\n"
            "  SomeUndefinedConstant rescue nil\n"
            "end\n";

        size_t plen = sizeof(prefix) - 1;
        size_t mlen = sizeof(middle) - 1;
        size_t total = plen + size + mlen;

        char *script = (char *)malloc(total + 1);
        if (script) {
            memcpy(script, prefix, plen);
            memcpy(script + plen, data, size);
            memcpy(script + plen + size, middle, mlen);
            script[total] = '\0';

            mrb_state *mrb2 = mrb_open();
            if (mrb2) {
                /* mrb_load_nstring: public entry point not used by prior
                 * harnesses; routes through mrb_load_nstring_cxt ->
                 * mrb_load_exec -> mrb_top_run -> vm, and the const_missing
                 * override drives mrb_funcall_argv during table mutation. */
                mrb_load_nstring(mrb2, script, total);
                mrb_close(mrb2);
            }
            free(script);
        }
    }

    return 0;
}