#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/string.h>
#include <mruby/hash.h>

/* Drive the fuzzed bytes through mrb_load_string (anchored route into the
 * touched env-unshare / string-hash region), then open a NEW route:
 * explicitly funcall "hash" on a String built from the same bytes via
 * mrb_funcall_argv, and stress the GC so a missing write barrier on an
 * unshared env can surface a use-after-free along a different entry path. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Anchor: feed the PoC bytes to the loader exactly like the reference. */
    mrb_load_string(mrb, code);

    /* Provoke sweep so any object whose env was unshared without a write
     * barrier becomes reclaimable. */
    mrb_full_gc(mrb);

    /* NEW ROUTE: build a String from the same bytes and call "hash" on it
     * directly via mrb_funcall_argv -> obj_hash_code -> mrb_str_hash ->
     * mrb_byte_hash_step, without going through a parsed hash literal.
     * This exercises the funcall path into the region not taken by the
     * accepted harnesses. */
    {
        mrb_value str = mrb_str_new(mrb, (const char *)data, (mrb_int)size);
        mrb_sym hsym = mrb_intern_lit(mrb, "hash");

        /* Use the string as a hash key as well, re-entering the hash-insert
         * path (ht_set_without_ib_adjustment -> ib_it_init -> obj_hash_code). */
        mrb_value h = mrb_hash_new(mrb);
        mrb_hash_set(mrb, h, str, mrb_fixnum_value(1));

        /* Interleave GC to maximise chance of freeing live-but-unbarriered
         * objects between the funcall and the hash computation. */
        mrb_full_gc(mrb);

        (void)mrb_funcall_argv(mrb, str, hsym, 0, NULL);

        /* Re-read the key back out, driving another hash computation. */
        (void)mrb_hash_get(mrb, h, str);
    }

    /* A second load to re-enter the VM / env-unshare machinery after GC. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}