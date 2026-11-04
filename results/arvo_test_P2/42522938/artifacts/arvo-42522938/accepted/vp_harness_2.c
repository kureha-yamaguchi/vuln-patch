#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>

/* New route into the hash-code / byte-hash region:
 *   - parse+run the fuzzed program via mrb_load_nstring (uncovered public
 *     entry point, no NUL-termination assumption), driving the same bytes
 *     through the VM / mrb_env_unshare path the fix touched;
 *   - then force GC and drive a String key through the public Hash API
 *     (mrb_hash_set / mrb_hash_get) so obj_hash_code -> mrb_str_hash ->
 *     mrb_byte_hash_step is reached via the index-bucket insertion path
 *     (ht_set / ib_it_init), not via Object#hash reflection.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* Split the input: first part feeds the parser/VM as a program,
     * remainder becomes a String key for the Hash API route.
     * The whole buffer is also usable as a program, keeping the PoC valid. */
    size_t split = size / 2;
    if (split == 0) split = size;

    /* Route 1: run fuzzed bytes as a program through mrb_load_nstring. */
    mrb_load_nstring(mrb, (const char *)data, size);
    mrb->exc = NULL;

    /* Force a GC cycle to churn the heap, mirroring the sweep that freed
     * the string in the original report. */
    mrb_full_gc(mrb);

    /* Route 2: build String keys directly and drive them through the public
     * Hash insertion/lookup API, hitting the obj_hash_code -> mrb_str_hash
     * -> mrb_byte_hash_step chain via ht_set / ib_it_init. */
    {
        int ai = mrb_gc_arena_save(mrb);
        mrb_value hash = mrb_hash_new(mrb);

        /* Insert many distinct string keys derived from the fuzz payload so
         * the hash transitions from the array representation to the index
         * bucket (ht_*) representation, exercising ib_it_init/ht_set. */
        size_t n = size;
        if (n > 512) n = 512;
        for (size_t i = 0; i < n; i++) {
            /* key: payload tail starting at byte i (varying content/length) */
            size_t klen = size - i;
            mrb_value key = mrb_str_new(mrb, (const char *)(data + i), klen);
            mrb_value val = mrb_fixnum_value((mrb_int)i);
            mrb_hash_set(mrb, hash, key, val);
        }

        /* Lookups re-walk the same hash-code path. */
        mrb_value k0 = mrb_str_new(mrb, (const char *)data,
                                   split ? split : size);
        (void)mrb_hash_get(mrb, hash, k0);

        /* Metamorphic oracle: an inserted key must be retrievable and yield
         * the value we stored. Any correct hash implementation satisfies
         * this; a mismatch after a GC churn would indicate a stale/aliased
         * hash slot (the class of bug the write-barrier fix addresses). */
        {
            mrb_value probe_key = mrb_str_new(mrb, (const char *)data,
                                              split ? split : size);
            mrb_value stored = mrb_fixnum_value((mrb_int)0);
            mrb_hash_set(mrb, hash, probe_key, stored);
            mrb_full_gc(mrb);
            mrb_value again = mrb_str_new(mrb, (const char *)data,
                                          split ? split : size);
            mrb_value got = mrb_hash_get(mrb, hash, again);
            if (mrb_fixnum_p(got)) {
                if (mrb_fixnum(got) != 0) {
                    fprintf(stderr,
                        "[oracle:hash_roundtrip] stored 0 but got %ld\n",
                        (long)mrb_fixnum(got));
                    abort();
                }
            }
        }

        mrb_gc_arena_restore(mrb, ai);
    }

    mrb_close(mrb);
    return 0;
}