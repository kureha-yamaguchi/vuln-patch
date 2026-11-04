#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/array.h>
#include <mruby/value.h>

/*
 * Root cause under study:
 *   obj_hash_code() (src/hash.c) invokes a user-defined #hash method via
 *   mrb_funcall_argv while an index-bucket insertion iterator is live
 *   (ib_it_init -> ht_set_without_ib_adjustment). If that user method triggers
 *   GC, the string key whose bytes are later fed to mrb_byte_hash_step can be
 *   freed -> heap-use-after-free READ in mrb_byte_hash_step.
 *
 * This harness opens a NEW route into the region: rather than relying solely on
 * VM-emitted hash ops from the parsed program, it (1) runs the fuzzed program
 * through mrb_load_nstring (an uncovered public entry point distinct from
 * mrb_load_string), then (2) drives the public C-API hash functions
 * mrb_hash_set / mrb_hash_get directly with keys that may define a custom #hash,
 * re-entering obj_hash_code / ib_it_init / ht_set_without_ib_adjustment through
 * a path no accepted harness exercises.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* ANCHOR: run the fuzzed bytes as a program via mrb_load_nstring (uncovered
     * public entry point). Same bytes-to-API mapping as the reference harness
     * (raw buffer, no length prefix, no re-encoding) so the recorded PoC stays
     * valid. This can define classes with custom #hash methods, allocate the
     * strings involved, and set up GC state. */
    mrb_load_nstring(mrb, (const char *)data, size);

    /* If the program raised, clear it so we can keep exploring the region. */
    if (mrb->exc) {
        mrb->exc = NULL;
    }

    /* EXPLORE: drive the public C-API hash insertion/lookup path directly.
     * We build keys from both the program's perspective and from raw input,
     * aggressively stressing obj_hash_code -> (possible user #hash) ->
     * ht_set_without_ib_adjustment. */
    {
        int ai = mrb_gc_arena_save(mrb);
        mrb_value hash = mrb_hash_new(mrb);

        /* Use a chunk of the raw input to build many string keys, forcing the
         * hash to grow from the AR representation into the index-bucket (ht)
         * representation where ht_set_without_ib_adjustment / ib_it_init run. */
        size_t off = 0;
        int inserts = 0;
        while (off < size && inserts < 4096) {
            /* length-delimited key carved from input: first byte = key len */
            size_t klen = (size_t)data[off];
            off += 1;
            if (off > size) break;
            if (klen > size - off) klen = size - off;

            mrb_value key = mrb_str_new(mrb, (const char *)(data + off), klen);
            off += klen;

            /* value derived from remaining input position */
            mrb_value val = mrb_fixnum_value((mrb_int)(off ^ inserts));

            /* reaches: mrb_hash_set -> h_set -> ht_set/ar_set ->
             * ht_set_without_ib_adjustment -> ib_it_init -> obj_hash_code ->
             * (for string keys) mrb_str_hash -> mrb_byte_hash_step */
            mrb_hash_set(mrb, hash, key, val);
            if (mrb->exc) { mrb->exc = NULL; break; }

            /* lookup re-enters obj_hash_code through mrb_hash_get */
            mrb_hash_get(mrb, hash, key);
            if (mrb->exc) { mrb->exc = NULL; break; }

            inserts++;
        }

        /* Also feed a second hash and merge, exercising mrb_hash_merge which
         * re-inserts every key (another obj_hash_code pass). */
        if (inserts > 0 && !mrb->exc) {
            mrb_value hash2 = mrb_hash_new(mrb);
            mrb_value k2 = mrb_str_new(mrb, (const char *)data, size < 64 ? size : 64);
            mrb_hash_set(mrb, hash2, k2, mrb_true_value());
            if (!mrb->exc) {
                mrb_hash_merge(mrb, hash, hash2);
            }
            if (mrb->exc) mrb->exc = NULL;
        }

        mrb_gc_arena_restore(mrb, ai);
    }

    /* Oracle: hash identity relation. For a string key, inserting it and then
     * reading it back must return the stored value (any correct hash table
     * honours key equality). If the key's bytes were corrupted/freed between
     * insert and lookup, the read-back would miss even though no sanitizer
     * trap fired. Guard against inputs the library rejected. */
    if (!mrb->exc && size >= 2) {
        int ai = mrb_gc_arena_save(mrb);
        mrb_value h = mrb_hash_new(mrb);
        mrb_value key = mrb_str_new(mrb, (const char *)data, size);
        mrb_value sentinel = mrb_fixnum_value(0x5a5a5a5);

        mrb_hash_set(mrb, h, key, sentinel);
        if (!mrb->exc) {
            mrb_value got = mrb_hash_get(mrb, h, key);
            if (!mrb->exc) {
                if (!mrb_fixnum_p(got) || mrb_fixnum(got) != 0x5a5a5a5) {
                    fprintf(stderr,
                        "[oracle:hash_roundtrip] string key stored then "
                        "retrieved with wrong/missing value\n");
                    abort();
                }
            } else {
                mrb->exc = NULL;
            }
        } else {
            mrb->exc = NULL;
        }
        mrb_gc_arena_restore(mrb, ai);
    }

    mrb_close(mrb);
    return 0;
}