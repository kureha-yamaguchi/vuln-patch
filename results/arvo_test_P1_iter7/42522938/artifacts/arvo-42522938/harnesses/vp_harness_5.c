#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: ht_set_without_ib_adjustment — Hash#store entry point.
 *
 * Anchor: feed the raw (data,size) bytes to mrb_load_string exactly as the
 * reference harness does, so the recorded PoC still reproduces at the known
 * site when replayed.
 *
 * Explore: before the anchored load, drive the SAME fuzz bytes through a
 * second, independently-opened mrb_state via a DIFFERENT public entry path —
 * mrb_load_nstring_cxt with an explicit mrbc_context (a project function none
 * of the accepted harnesses call). We wrap the fuzzed bytes inside a Ruby
 * scaffold that exercises Hash#store with user-defined #hash/#eql? that run
 * GC during insertion into an already-table-mode hash, which is the H3 route
 * into ht_set_without_ib_adjustment -> ib_it_init -> obj_hash_code.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* --- Exploration route: Hash#store with GC-triggering user keys. ---
     * Build a container script IN the harness that forces table-mode and
     * Hash#store re-insertion, splicing the fuzz bytes into the user method
     * bodies so the fuzzer can mutate the dialect that drives the rebuild.
     */
    {
        /* Carve a small count field from the first byte to vary how many
         * entries get stored (crossing AR_MAX_SIZE into table mode). Give
         * libFuzzer the whole range; do not clamp to "safe" values. */
        unsigned nkeys = (unsigned)data[0];

        const char *tmpl_head =
            "class K\n"
            "  def initialize(i); @i=i; end\n"
            "  def hash\n"
            "    GC.start\n"
            "    s = \"";
        const char *tmpl_mid =
            "\"\n"
            "    (@i & 7).times { s = s + s }\n"
            "    GC.start\n"
            "    @i\n"
            "  end\n"
            "  def eql?(o)\n"
            "    GC.start\n"
            "    o.is_a?(K) && o.instance_variable_get(:@i) == @i\n"
            "  end\n"
            "end\n"
            "h = {}\n";
        const char *tmpl_tail_fmt =
            "%u.times { |i| h.store(K.new(i), i); GC.start }\n"
            "h.store(K.new(0), :again)\n";

        /* sanitize fuzz payload into a Ruby double-quoted string literal body:
         * strip NULs, backslashes and double-quotes so it stays a valid lit. */
        char *body = (char *)malloc(size + 1);
        if (body) {
            size_t bn = 0;
            for (size_t i = 0; i < size; i++) {
                uint8_t c = data[i];
                if (c == '\0' || c == '"' || c == '\\' || c == '\n' || c == '\r')
                    continue;
                body[bn++] = (char)c;
            }
            body[bn] = '\0';

            size_t cap = strlen(tmpl_head) + bn + strlen(tmpl_mid) +
                         strlen(tmpl_tail_fmt) + 64;
            char *script = (char *)malloc(cap);
            if (script) {
                int off = 0;
                off += snprintf(script + off, cap - off, "%s", tmpl_head);
                memcpy(script + off, body, bn);
                off += (int)bn;
                off += snprintf(script + off, cap - off, "%s", tmpl_mid);
                off += snprintf(script + off, cap - off, tmpl_tail_fmt, nkeys);

                mrb_state *mrb2 = mrb_open();
                if (mrb2) {
                    mrbc_context *cxt = mrbc_context_new(mrb2);
                    if (cxt) {
                        mrb_load_nstring_cxt(mrb2, script, strlen(script), cxt);
                        mrbc_context_free(mrb2, cxt);
                    }
                    mrb_close(mrb2);
                }
                free(script);
            }
            free(body);
        }
    }

    /* --- Anchor: exact reference byte-to-API mapping for the recorded PoC. --- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) {
            return 0;
        }
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    return 0;
}