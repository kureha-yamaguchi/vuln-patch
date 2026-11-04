#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H6: drive codegen(NODE_SCALL) -> gen_call(safe=1) -> dispatch via safe-navigation
 * chains on literal receivers / attr-assignment, then preserve the PoC anchor
 * mapping by also feeding the raw fuzz bytes to mrb_load_string. */

static int ident_byte(uint8_t b, char *out) {
    /* map a fuzz byte to a safe identifier character */
    static const char tbl[] = "abcdefghijklmnopqrstuvwxyz";
    *out = tbl[b % 26];
    return 1;
}

/* Build a safe-navigation scaffold from fuzz bytes. The receiver chain and
 * method names are carved from the input so the fuzzer owns them. */
static char *build_scall_program(const uint8_t *data, size_t size, size_t *out_len) {
    /* literal receivers that trigger peephole/foldable paths */
    static const char *recvs[] = { "nil", "true", "false", "1", "1*1", "(0)" };
    size_t nrecv = sizeof(recvs) / sizeof(recvs[0]);

    uint8_t sel = size > 0 ? data[0] : 0;
    const char *recv = recvs[sel % nrecv];

    /* number of chained &. links carved from byte 1 (unclamped intent: 0..31) */
    uint8_t links = size > 1 ? (data[1] & 0x1f) : 1;

    /* reserve generously */
    size_t cap = (size_t)links * 24 + size + 64;
    char *buf = (char *)malloc(cap);
    if (!buf) return NULL;

    size_t pos = 0;
    pos += (size_t)snprintf(buf + pos, cap - pos, "%s", recv);

    size_t di = 2;
    for (uint8_t i = 0; i < links && pos + 8 < cap; i++) {
        char c = 'a';
        if (di < size) { ident_byte(data[di], &c); di++; }
        /* alternate between a plain safe call and a safe attr-assignment */
        if ((i & 1) && i + 1 == links) {
            /* last link is an attr assignment: a&.b = 2 (gen_assignment path) */
            buf[pos++] = '&'; buf[pos++] = '.'; buf[pos++] = c;
            pos += (size_t)snprintf(buf + pos, cap - pos, " = 2");
        } else {
            buf[pos++] = '&'; buf[pos++] = '.'; buf[pos++] = c;
            /* sometimes with an argument (literal, foldable) */
            if (data && i < size && (data[i] & 1)) {
                pos += (size_t)snprintf(buf + pos, cap - pos, "(1)");
            } else {
                buf[pos++] = '(';
                buf[pos++] = ')';
            }
        }
    }
    buf[pos] = '\0';
    *out_len = pos;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- NEW ROUTE: mrb_load_nstring on a safe-navigation scaffold (H6) ---- */
    {
        size_t prog_len = 0;
        char *prog = build_scall_program(data, size, &prog_len);
        if (prog) {
            mrb_state *mrb = mrb_open();
            if (mrb) {
                /* mrb_load_nstring is a public entry not reached by any accepted
                 * harness; it compiles + runs the generated SCALL chain, driving
                 * gen_call(safe=1) -> dispatch. */
                mrb_load_nstring(mrb, prog, prog_len);
                mrb_close(mrb);
            }
            free(prog);
        }
    }

    /* ---- ANCHOR: preserve the exact reference byte-to-API mapping for the PoC.
     * Raw fuzz bytes, NUL-terminated, straight into mrb_load_string. This keeps
     * the recorded PoC a valid trigger for the known dispatch overflow. ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_state *mrb = mrb_open();
            if (mrb) {
                mrb_load_string(mrb, code);
                mrb_close(mrb);
            }
            free(code);
        }
    }

    return 0;
}