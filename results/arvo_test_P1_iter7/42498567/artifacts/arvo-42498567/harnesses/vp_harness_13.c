#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H8 harness: drive codegen -> dispatch via a NEW route (mrbc_context with
 * no_exec + dump_result, exercising mrb_load_nstring_cxt / mrb_codedump_all),
 * and inflate the conditional/loop body so generated iseq approaches ~32KiB,
 * pushing the jump-link chain walk in dispatch() toward the INT16_MAX boundary.
 *
 * ANCHOR: the exact byte-to-API mapping of the reference harness is preserved
 * for the main input (NUL-terminated copy of the fuzz bytes passed straight to
 * mrb_load_* with no prefix / no re-encoding). The seeded PoC therefore still
 * reaches dispatch along the original route via the first (plain) load.
 *
 * EXPLORE: after the plain load, the same bytes are re-driven through a
 * compile-only (no_exec) + dump path, and separately wrapped inside a large
 * while/if body (N repetitions, N carved from the last byte) to inflate iseq.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: reference mapping, verbatim byte-to-API ---- */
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

    /* ---- EXPLORE 1: compile-only + dump route (no_exec, dump_result) ----
     * New project functions on this route: mrbc_context_new, mrbc_filename,
     * mrb_load_nstring_cxt with no_exec/dump_result set, mrb_codedump_all via
     * mrb_load_exec's dump path, mrb_parser_free. This reaches codegen/dispatch
     * without ever running the generated proc, so a bad jump link written by
     * dispatch surfaces during codegen rather than being masked by the VM. */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) return 0;
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                c->no_exec = TRUE;
                c->dump_result = TRUE;
                mrbc_filename(mrb, c, "fuzz_h8.rb");
                /* same bytes, same NUL-terminated form, via the cxt entry */
                mrb_load_nstring_cxt(mrb, code, size, c);
                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
        free(code);
    }

    /* ---- EXPLORE 2: inflate conditional/loop body toward ~32KiB iseq ----
     * Wrap the fuzz body inside a large while/if construct repeated N times so
     * the jump-link chain in codegen is walked when s->pc has grown close to
     * INT16_MAX. N is carved from the last byte and given full range (not
     * clamped to a "safe" value) so the fuzzer can steer the offset boundary. */
    {
        /* carve N from the last fuzz byte; keep the controlling field raw */
        unsigned n = (unsigned)data[size - 1];
        /* scale so total text stays bounded-but-large; 1..256 copies */
        unsigned reps = n + 1;

        /* Pick wrapper by a second carved byte to vary the construct. */
        unsigned sel = (size >= 2) ? (unsigned)data[size - 2] : 0;

        const char *open;
        const char *close;
        switch (sel & 3) {
            case 0: open = "while 1*1\n"; close = "break if nil\nend\n"; break;
            case 1: open = "if 1*1\n";    close = "end\n";              break;
            case 2: open = "until nil\n"; close = "break\nend\n";       break;
            default:open = "x = (1*1) && (";close = ")\n";              break;
        }

        size_t olen = strlen(open);
        size_t clen = strlen(close);

        /* Guard against runaway allocation; cap total around ~48KiB. */
        size_t body_budget = 48 * 1024;
        size_t per = size + 1; /* body + newline separator */
        size_t max_reps = (per ? (body_budget / per) : 0);
        if (max_reps == 0) max_reps = 1;
        if (reps > max_reps) reps = (unsigned)max_reps;
        if (reps == 0) reps = 1;

        size_t total = olen + clen + (size_t)reps * (size + 1) + 1;
        char *buf = (char *)malloc(total);
        if (buf) {
            char *p = buf;
            memcpy(p, open, olen); p += olen;
            for (unsigned i = 0; i < reps; i++) {
                memcpy(p, data, size); p += size;
                *p++ = '\n';
            }
            memcpy(p, close, clen); p += clen;
            *p = '\0';

            mrb_state *mrb = mrb_open();
            if (mrb) {
                mrb_load_string(mrb, buf);
                mrb_close(mrb);
            }
            free(buf);
        }
    }

    return 0;
}