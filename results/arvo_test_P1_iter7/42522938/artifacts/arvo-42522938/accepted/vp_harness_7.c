#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H4: obj_hash_code String-key fast path (MRB_TT_STRING -> mrb_str_hash ->
 * mrb_byte_hash_step). The MRB_TT_STRING branch of obj_hash_code hashes the
 * key RString directly with no liveness check. If a concurrent incremental
 * GC sweep frees a non-embedded (heap-buffer) String key while a hash's
 * index table is being rebuilt (ar->ht conversion or ht growth/compaction),
 * mrb_byte_hash_step reads a freed buffer.
 *
 * Anchor: feed the raw (data,size) to mrb_load_string exactly like the
 * reference harness, so the recorded PoC still triggers at the known site.
 *
 * Explore: drive the SAME VM through a second, context-driven load path
 * (mrb_load_nstring_cxt) whose script builds many large heap-allocated
 * String keys into a growing Hash under GC pressure, exercising the
 * String-key fast path of obj_hash_code that the PoC's user-#hash path
 * does not cover.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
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

    /* ---- EXPLORE: new route, String-key fast path with GC pressure ---- */
    {
        /*
         * Carve a few control bytes from the front of the input so libFuzzer's
         * mutations vary the pressure. Do NOT clamp these to "safe" values; let
         * the full range through.
         */
        unsigned nkeys   = (unsigned)data[0];                      /* hash size driver */
        unsigned keylen  = (size >= 2) ? (unsigned)data[1] : 7u;   /* heap String key length */
        unsigned gcmod   = (size >= 3) ? (unsigned)data[2] : 1u;   /* GC.start cadence */
        unsigned delmod  = (size >= 4) ? (unsigned)data[3] : 0u;   /* deletion holes -> compress path */

        /* Make keys big enough to be non-embedded so str_decref frees a buffer. */
        if (keylen < 32) keylen += 32;
        if (gcmod == 0) gcmod = 1;

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                /*
                 * Build a Ruby prologue that:
                 *  - forces incremental (step) GC so sweeps can run mid-operation,
                 *  - inserts many distinct large heap String keys into one Hash,
                 *    crossing AR_MAX_SIZE and the ib growth thresholds so the index
                 *    table is rebuilt (re-hashing every existing String key),
                 *  - optionally deletes some keys to leave holes (compress path),
                 *  - calls GC.start / GC.step inside the loop to drive sweeping
                 *    while the table rebuild re-hashes the String keys.
                 */
                char prologue[1024];
                int n = snprintf(prologue, sizeof(prologue),
                    "GC.disable rescue nil\n"
                    "GC.enable rescue nil\n"
                    "h = {}\n"
                    "base = \"K\" * %u\n"
                    "n = %u\n"
                    "gm = %u\n"
                    "dm = %u\n"
                    "i = 0\n"
                    "while i < n\n"
                    "  k = base + i.to_s + (\"x\" * (i %% 17))\n"
                    "  h[k] = i\n"
                    "  (GC.start rescue nil) if (i %% gm) == 0\n"
                    "  (GC.step rescue nil)\n"
                    "  if dm > 0 && (i %% (dm + 1)) == 0 && i > 0\n"
                    "    dk = base + (i/2).to_s\n"
                    "    h.delete(dk)\n"
                    "  end\n"
                    "  i += 1\n"
                    "end\n"
                    "(GC.start rescue nil)\n"
                    "h.each_key { |kk| kk.hash }\n",
                    keylen, nkeys, gcmod, delmod);

                if (n > 0 && (size_t)n < sizeof(prologue)) {
                    mrb_load_nstring_cxt(mrb, prologue, (size_t)n, c);
                }

                /*
                 * Also re-drive the fuzzed payload through the context path in the
                 * SAME VM, so mutated PoC bytes can interact with the populated
                 * hash machinery via a different public entry point than the
                 * anchor used. Guard against embedded NULs by using the length form.
                 */
                {
                    char *payload = (char *)malloc(size + 1);
                    if (payload) {
                        memcpy(payload, data, size);
                        payload[size] = '\0';
                        mrb_load_nstring_cxt(mrb, payload, size, c);
                        free(payload);
                    }
                }

                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
    }

    return 0;
}