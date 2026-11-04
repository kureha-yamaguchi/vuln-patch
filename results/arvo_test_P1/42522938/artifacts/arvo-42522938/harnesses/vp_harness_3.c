#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/value.h>

/*
 * Root cause under test:
 *   obj_hash_code() re-enters the VM via mrb_funcall(key, "hash") for a
 *   String key; GC during that re-entrant call can free the key's string
 *   buffer, and mrb_str_hash() then reads the freed bytes
 *   (heap-use-after-free in mrb_byte_hash_step).
 *
 * New route: drive the fuzzed bytes through mrb_load_nstring_cxt with a
 * real mrbc_context (not covered by prior harnesses), then independently
 * exercise obj_hash_code via mrb_hash_get on a String key (a different
 * entry into ib_it_init/obj_hash_code than mrb_hash_set used before).
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* ---- Route 1: new entry point mrb_load_nstring_cxt with a context ---- */
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
        /* Anchor: same bytes-to-API mapping as the reference harness,
         * but routed through the context-carrying public entry point.
         * No NUL terminator required (nstring variant takes a length). */
        mrb_load_nstring_cxt(mrb, (const char *)data, size, cxt);
        if (mrb->exc) {
            mrb->exc = NULL;
        }
        mrbc_context_free(mrb, cxt);
    }

    /* ---- Route 2: reach obj_hash_code via mrb_hash_get / mrb_hash_set ----
     * Use fuzzed bytes to build a String key, then look it up.  This drives
     * ib_it_init -> obj_hash_code -> mrb_str_hash with a String key whose
     * lifetime overlaps VM/GC activity triggered above, probing the same
     * root cause (String-key hashing crossing GC) via a distinct call path.
     */
    {
        int ai = mrb_gc_arena_save(mrb);

        mrb_value h = mrb_hash_new(mrb);

        /* Split the input: first byte picks how many entries, rest is key data. */
        size_t nkeys = (size_t)(data[0] & 0x1f) + 1;
        const uint8_t *payload = data + 1;
        size_t plen = size - 1;

        for (size_t i = 0; i < nkeys && plen > 0; i++) {
            /* carve a slice for this key */
            size_t klen = (plen / nkeys) + 1;
            if (klen > plen) klen = plen;

            mrb_value key = mrb_str_new(mrb, (const char *)payload, (mrb_int)klen);
            mrb_value val = mrb_fixnum_value((mrb_int)i);

            /* Insert then immediately read back: both go through
             * obj_hash_code for a String key. */
            mrb_hash_set(mrb, h, key, val);
            (void)mrb_hash_get(mrb, h, key);

            if (mrb->exc) {
                mrb->exc = NULL;
                break;
            }
        }

        /* Force a second hash that merges, re-hashing all String keys again,
         * to maximise overlap between String-key hashing and GC sweeping. */
        if (!mrb->exc) {
            mrb_value h2 = mrb_hash_new(mrb);
            mrb_hash_merge(mrb, h2, h);
            if (mrb->exc) mrb->exc = NULL;
        }

        mrb_gc_arena_restore(mrb, ai);
    }

    if (mrb->exc) {
        mrb->exc = NULL;
    }

    mrb_close(mrb);
    return 0;
}