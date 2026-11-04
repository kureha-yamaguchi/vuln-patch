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

/* Keep the PoC's bytes->API mapping as a Ruby script (anchor), but first
 * open a NEW ROUTE: drive mrb_hash_set (public C API, H5) directly with
 * fuzzer-owned keys/values, crossing the AR->HT conversion threshold so the
 * index table is rebuilt via obj_hash_code while keys are not yet barriered.
 * This is the barrier-ordering site the PoC never reaches from C. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    mrb_state *mrb = mrb_open();
    if (!mrb) return 0;

    /* ---- carve control fields from the head of the input ---- */
    /* number of entries to insert (give the fuzzer the whole range) */
    uint32_t n_entries = (uint32_t)data[0];
    /* key-length chunk for String keys */
    uint32_t klen = size > 1 ? (uint32_t)data[1] : 1;
    if (klen == 0) klen = 1;
    /* mode selector decides key dialect each iteration */
    uint32_t mode = size > 2 ? (uint32_t)data[2] : 0;

    const uint8_t *payload = data + 3 <= data + size ? data + 3 : data;
    size_t payload_len = (size > 3) ? size - 3 : 0;

    int ai = mrb_gc_arena_save(mrb);

    /* ---- ROUTE H5: direct mrb_hash_set loop from C ---- */
    mrb_value h = mrb_hash_new(mrb);
    /* protect the hash across all the allocations below */
    mrb_gc_protect(mrb, h);

    for (uint32_t i = 0; i < n_entries; i++) {
        mrb_value key, val;

        /* pick a bytes-derived slice for String keys so repeated keys and
         * unique keys both occur, forcing holes and growth */
        size_t off = payload_len ? ((size_t)(i * 7u) % payload_len) : 0;
        size_t avail = payload_len > off ? payload_len - off : 0;
        size_t use = klen < avail ? klen : avail;

        switch ((mode + i) & 3u) {
        case 0:
            /* heap-allocated (non-embedded) String key when use is large */
            if (use > 0)
                key = mrb_str_new(mrb, (const char *)(payload + off), (mrb_int)use);
            else
                key = mrb_str_new(mrb, "", 0);
            break;
        case 1:
            /* fixnum key, fuzzer-controlled value */
            key = mrb_fixnum_value((mrb_int)(i ^ (uint32_t)(use + off)));
            break;
        case 2:
            /* duplicate-prone string to create collisions / updates */
            key = mrb_str_new(mrb, (const char *)payload,
                              payload_len ? (mrb_int)(payload_len & 0x0f) : 0);
            break;
        default:
            key = mrb_fixnum_value((mrb_int)i);
            break;
        }

        /* value carries an allocating String to drive heap pressure during
         * the table rebuild that each insertion may trigger */
        if (payload_len)
            val = mrb_str_new(mrb, (const char *)payload,
                              (mrb_int)(payload_len > 64 ? 64 : payload_len));
        else
            val = mrb_fixnum_value((mrb_int)i);

        /* THE anchored site for H5: barrier ordering lives here */
        mrb_hash_set(mrb, h, key, val);

        /* ---- metamorphic oracle: what we just stored must read back ---- */
        /* Only valid for fixnum keys (value equality for Strings would need
         * content compare; fixnum keys give a cheap immediate relation). */
        if (((mode + i) & 3u) == 1) {
            mrb_value got = mrb_hash_get(mrb, h, key);
            if (mrb_fixnum_p(key) && mrb_undef_p(got)) {
                fprintf(stderr,
                    "[oracle:h5_lost_key] key just inserted via mrb_hash_set "
                    "is not retrievable via mrb_hash_get\n");
                abort();
            }
        }

        if (mrb->exc) { mrb->exc = NULL; break; }
    }

    mrb_gc_arena_restore(mrb, ai);

    /* ---- ANCHOR: run the fuzz bytes as a Ruby script (PoC mapping) ----
     * ObjectSpace.count_objects(h) path exercises mrb_hash_set repeatedly
     * with symbol/fixnum keys under GC pressure; the raw bytes also drive the
     * same Hash#[]= -> ht_set machinery the PoC used. */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_nstring(mrb, code, size);
            if (mrb->exc) mrb->exc = NULL;
            free(code);
        }
    }

    mrb_close(mrb);
    return 0;
}