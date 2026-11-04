#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/value.h>

/*
 * H1-flavoured sibling harness.
 *
 * Anchor: feed the fuzz bytes to mrb_load_string EXACTLY as the reference
 * harness does (malloc(size+1), memcpy, NUL terminate) so the recorded PoC
 * fires unchanged.
 *
 * New route: after evaluating the fuzzed Ruby source, drive the same bytes
 * through mrb_hash_merge (a public Hash API that NO accepted harness calls).
 * mrb_hash_merge re-inserts every entry of hash2 into hash1 via h_set, which
 * runs the ar_set -> ht_init -> ht_set index-table rebuild and re-hashes each
 * key through obj_hash_code -> mrb_funcall_argv.  If the fuzzed script defined
 * a class/#hash that runs GC, merging exercises the exact AR->HT conversion
 * assumption (keys stay reachable through the whole rebuild) from a different
 * public entry point than Hash#[]=.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- anchor: identical byte-to-API mapping as the reference harness ---- */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* This reproduces the PoC exactly (same call, same bytes). */
    mrb_value script_result = mrb_load_string(mrb, code);
    (void)script_result;

    /* Clear any exception raised by the script so the new route runs on the
       fixed build (where the PoC no longer crashes). */
    mrb->exc = NULL;

    /* ---- new route into the hash-rebuild region via mrb_hash_merge ---- */
    /* Build two hashes populated with keys derived from the fuzz payload, then
       merge hash2 into hash1.  The merge re-inserts each key, crossing
       AR_MAX_SIZE for larger inputs and triggering the ht_init/ht_set rebuild
       that re-hashes keys through obj_hash_code. */
    {
        mrb_value h1 = mrb_hash_new(mrb);
        mrb_value h2 = mrb_hash_new(mrb);

        /* Derive the number of entries from the first byte, but let the fuzzer
           drive the whole range (no clamping to a "safe" value). */
        uint32_t nkeys = (uint32_t)data[0];
        /* Spread keys across both hashes using the payload bytes as key/value
           material so distinct keys are produced and the index table grows. */
        uint32_t i;
        for (i = 0; i < nkeys; i++) {
            /* Use payload bytes (wrapping) to form a short string key. */
            size_t off = (size_t)i % size;
            size_t klen = (size - off) > 8 ? 8 : (size - off);
            mrb_value key = mrb_str_new(mrb, code + off, (mrb_int)klen);
            mrb_value val = mrb_fixnum_value((mrb_int)i);

            if ((i & 1u) == 0) {
                mrb_hash_set(mrb, h1, key, val);
            } else {
                mrb_hash_set(mrb, h2, key, val);
            }
            if (mrb->exc) { mrb->exc = NULL; break; }
        }

        /* The exercised sibling entry point: re-insert all of h2's entries into
           h1, rebuilding h1's index table and re-hashing every key. */
        mrb_hash_merge(mrb, h1, h2);
        if (mrb->exc) { mrb->exc = NULL; }

        /* Merge the other direction too, to also exercise growth/compaction on
           the larger container. */
        mrb_hash_merge(mrb, h2, h1);
        if (mrb->exc) { mrb->exc = NULL; }
    }

    mrb_close(mrb);
    free(code);
    return 0;
}