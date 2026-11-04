#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H6: obj_hash_code Bignum/Complex/Rational key dialect.
 *
 * Anchor: feed (data,size) to mrb_load_string exactly as the reference
 * harness does (NUL-terminated copy, no prefix, no re-encoding), so the
 * recorded PoC still drives the known AR->HT conversion path.
 *
 * Explore: before replaying the raw bytes, synthesize a second script in
 * the harness that builds a hash whose keys are Bignum / Complex / Rational
 * literals, forcing a table rebuild while re-hashing those keys through
 * obj_hash_code's default/funcall branch (mrb_bint_hash / complex_hash /
 * rational_hash -> mrb_byte_hash_step). Heavy allocation + GC.start during
 * key building drives incremental sweep during the half-built rebuild.
 *
 * A few fuzz bytes select the numeric dialect and sizes so the fuzzer owns
 * the literals and GC placement, exploring the type branch the PoC's
 * String/user-#hash path never visits.
 */

static mrb_bool g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    (void)g_inited;

    /* ---- Exploration pass: numeric-key dialect hash rebuild ---- */
    /* Carve control fields from the first few bytes (give full range). */
    uint8_t dialect = data[0];                 /* which numeric key type   */
    uint32_t count  = 0;
    uint32_t gcmod  = 0;
    if (size >= 5) {
        count = ((uint32_t)data[1] << 8) | (uint32_t)data[2];
        gcmod = ((uint32_t)data[3] << 8) | (uint32_t)data[4];
    } else {
        count = (uint32_t)data[0];
    }

    /* Keep per-input work small/fast but enough to cross AR_MAX_SIZE and
       trigger index-bucket growth (which re-hashes every key). */
    uint32_t n = count % 300u + 40u;
    uint32_t every = (gcmod % 11u) + 1u;

    /* Build a Ruby program. The numeric literal expression per key is
       chosen by the dialect field; all of these route obj_hash_code's
       default branch into the matching _hash helper. */
    const char *expr;
    switch (dialect % 6u) {
        case 0:  expr = "k*10000000000000000000000 + 1"; break; /* Bignum */
        case 1:  expr = "Complex(k, 1)";                 break; /* Complex */
        case 2:  expr = "Rational(k, 3)";                break; /* Rational */
        case 3:  expr = "Time.at(k)";                    break; /* Time */
        case 4:  expr = "k * 123456789012345678901234567890"; break; /* Bignum */
        default: expr = "Complex(k*99999999999999999, 2)"; break; /* Complex+Bignum */
    }

    {
        /* Allocate a scratch buffer for the generated script. */
        char *prog = (char *)malloc(1024);
        if (prog) {
            snprintf(prog, 1024,
                "h = {}\n"
                "begin\n"
                "  %u.times do |k|\n"
                "    key = (%s)\n"
                "    h[key] = \"v#\" + k.to_s\n"
                "    GC.start if (k %% %u) == 0\n"
                "  end\n"
                "  %u.times { |k| h[(%s)] }\n"
                "rescue NameError, NoMethodError, ArgumentError, RangeError, TypeError\n"
                "rescue => e\n"
                "end\n",
                n, expr, every, n, expr);

            mrb_state *mrb_e = mrb_open();
            if (mrb_e) {
                mrb_load_string(mrb_e, prog);
                mrb_close(mrb_e);
            }
            free(prog);
        }
    }

    /* ---- Anchor pass: replay raw bytes exactly like the reference harness ---- */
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