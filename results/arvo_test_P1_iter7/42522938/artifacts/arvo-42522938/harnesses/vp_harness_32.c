#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>

/*
 * H5: mrb_hash_set barrier-ordering root cause.
 *
 * Anchor: feed the PoC bytes to mrb_load_string EXACTLY as the reference
 * harness does (malloc(size+1), memcpy, NUL terminate, pass the whole buffer).
 * This reproduces the recorded crash path (ar_set -> ht_init -> obj_hash_code
 * -> mrb_funcall_argv -> ... -> mrb_byte_hash_step) when the PoC bytes are
 * replayed.
 *
 * Exploration (new route the accepted set has not driven): after running the
 * fuzzed Ruby source, we drive the SAME parsed/evaluated program's return
 * value and fuzzer-controlled keys through mrb_hash_set / mrb_hash_get
 * directly from C. This is the public API where the key-before-barrier
 * ordering assumption lives. We build a Hash in C, cross the AR_MAX_SIZE
 * boundary and the ib growth thresholds by inserting many keys under heavy
 * allocation pressure, and interleave String keys (whose buffers str_decref
 * frees on sweep) plus whatever value the fuzzed program produced. The
 * number of insertions and key shapes are carved from the fuzz bytes and left
 * to the full range so the fuzzer can push the table into the rebuild window.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Run the fuzzed program first: this is the PoC's own path. */
    mrb_value prog_result = mrb_load_string(mrb, code);
    if (mrb->exc) {
        mrb->exc = NULL; /* clear so the C-side exploration can run cleanly */
    }

    /* ---- EXPLORATION: drive mrb_hash_set / mrb_hash_get from C (new route). ---- */
    {
        int ai = mrb_gc_arena_save(mrb);

        /* Carve controlling parameters from the fuzz bytes; do NOT clamp them
         * to "safe" values -- give the fuzzer the whole range so it can push
         * the table across AR_MAX_SIZE and the ib growth thresholds. */
        uint32_t n_insert = 0;
        if (size >= 2) {
            n_insert = ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        } else {
            n_insert = (uint32_t)data[0];
        }
        /* keep per-input work bounded so the fuzzer stays fast, but still large
         * enough to cross the array->hashtable conversion boundary */
        uint32_t cap = n_insert & 0x3FFu; /* up to 1023 insertions */

        mrb_value h = mrb_hash_new(mrb);

        /* Seed the key-shape selector from a fuzz byte. */
        uint8_t shape = (size >= 3) ? data[2] : 0;

        for (uint32_t i = 0; i < cap; i++) {
            mrb_value key;
            mrb_value val;

            /* Mix key shapes so the index rebuild re-hashes heap String keys
             * (str_decref frees their buffers on sweep) alongside fixnum/symbol
             * keys. Heavy String allocation drives incremental GC during the
             * rebuild -- exactly the window the barrier ordering misses. */
            uint8_t sh = (uint8_t)(shape + (uint8_t)i);
            switch (sh & 3) {
            case 0: {
                /* non-embedded string key (>= ~24 bytes forces heap buffer) */
                char buf[64];
                int len = snprintf(buf, sizeof(buf),
                                   "key_%u_padding_padding_%u", i, (unsigned)sh);
                key = mrb_str_new(mrb, buf, len);
                break;
            }
            case 1:
                key = mrb_fixnum_value((mrb_int)i);
                break;
            case 2: {
                char buf[48];
                int len = snprintf(buf, sizeof(buf), "s%u", i);
                key = mrb_str_new(mrb, buf, len);
                break;
            }
            default:
                key = mrb_fixnum_value((mrb_int)(i ^ 0x5a5a));
                break;
            }

            /* value: sometimes the fuzzed program's result, sometimes a fresh
             * heap string to add allocation pressure */
            if ((sh & 4) && !mrb_undef_p(prog_result)) {
                val = prog_result;
            } else {
                char vbuf[72];
                int vlen = snprintf(vbuf, sizeof(vbuf),
                                    "value_%u_filler_filler_%u", i, (unsigned)sh);
                val = mrb_str_new(mrb, vbuf, vlen);
            }

            /* Public API carrying the barrier-ordering assumption. */
            mrb_hash_set(mrb, h, key, val);

            /* Periodically read back, which can re-enter the hashing/probe
             * machinery on the half-built table. */
            if ((i & 0x1F) == 0) {
                (void)mrb_hash_get(mrb, h, key);
            }
        }

        /* Run a little Ruby on this same C-built hash to interleave VM-driven
         * GC and rehashing with the C-side table state. Fuzzer-owned script. */
        (void)mrb_load_string(mrb,
            "h = {}; i = 0; while i < 64; h[\"k#{i}pad_pad_pad_pad_pad\"] = i; i += 1; end; "
            "GC.start; h.each { |k,v| v }");
        if (mrb->exc) mrb->exc = NULL;

        mrb_gc_arena_restore(mrb, ai);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}