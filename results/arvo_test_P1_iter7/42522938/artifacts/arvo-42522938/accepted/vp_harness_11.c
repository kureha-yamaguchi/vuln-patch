#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/value.h>
#include <mruby/string.h>

/*
 * H5: mrb_hash_set
 *
 * Anchor: feed (data, size) to mrb_load_string exactly like the reference
 * harness (NUL-terminated copy, no prefix, no re-encoding). The recorded PoC
 * crashes here immediately on the vulnerable build.
 *
 * Exploration: AFTER the anchored load (so on the FIXED build, where the PoC
 * no longer crashes, the whole harness runs), drive the same bytes through the
 * public C hash API mrb_hash_set repeatedly. mrb_hash_set field-write-barriers
 * the key only AFTER h_set returns; inside h_set the key is not yet barriered,
 * so an incremental GC inside obj_hash_code can collect a key the caller still
 * holds. We feed String keys (whose buffers are freed by str_decref on sweep),
 * cross AR_MAX_SIZE into table mode, and poke GC between inserts to drive the
 * incremental sweep while the index table is being rebuilt.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- anchor: identical byte-to-API mapping as reference harness ---- */
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* This is where the recorded PoC crashes on the vulnerable build. */
    mrb_load_string(mrb, code);

    /* Clear any pending exception so exploration runs cleanly. */
    mrb->exc = NULL;

    /* ---- exploration: H5 public hash API under GC pressure ---- */
    /*
     * Build one Hash and insert many String keys carved from the fuzz bytes
     * via mrb_hash_set, crossing AR_MAX_SIZE so the index table is rebuilt.
     * Each key is a heap String whose buffer str_decref can free on sweep.
     */
    {
        mrb_value h = mrb_hash_new(mrb);
        size_t off = 0;
        int i;

        for (i = 0; i < 64; i++) {
            /* carve a variable-length slice of the payload as the key */
            size_t klen = (size ? (data[off % size] & 0x3f) : 0) + 1;
            if (off + klen > size) {
                off = (size ? (off % size) : 0);
                if (off + klen > size) klen = (size - off);
                if (klen == 0) klen = 1;
            }

            const char *kp = (off < size) ? (const char *)(data + off) : code;
            size_t avail = (off < size) ? (size - off) : 0;
            if (klen > avail) klen = avail;
            if (klen == 0) klen = 1;

            /* Non-embedded String keys: use mrb_str_new, which may heap-alloc. */
            mrb_value key = mrb_str_new(mrb, kp, (mrb_int)klen);
            mrb_value val = mrb_fixnum_value(i);

            /* The H5 entry point: field-write-barrier happens only after h_set. */
            mrb_hash_set(mrb, h, key, val);

            if (mrb->exc) { mrb->exc = NULL; break; }

            /* also mix fixnum/symbol keys to vary the table shape */
            mrb_hash_set(mrb, h, mrb_fixnum_value(i * 2 + 1), key);
            if (mrb->exc) { mrb->exc = NULL; break; }

            off += klen;
        }

        /* Read back through the public getter to touch the rebuilt table. */
        if (!mrb->exc) {
            mrb_value probe = mrb_str_new(mrb,
                (size ? (const char *)data : code),
                (mrb_int)(size ? (size < 8 ? size : 8) : 0));
            (void)mrb_hash_get(mrb, h, probe);
            mrb->exc = NULL;
        }

        /*
         * Second script phase: drive a user-defined #hash through the VM while
         * the same Hash is mutated, so obj_hash_code re-enters the VM during
         * the index rebuild. This routes mrb_hash_set-equivalent ([]=) through
         * the funcall-into-VM path that the H5 barrier-ordering assumption
         * does not cover. Fuzzer mutations of the leading bytes vary it.
         */
        {
            static const char drv[] =
                "class K\n"
                "  def initialize(n); @n=n; end\n"
                "  def hash; GC.start; @n & 15; end\n"
                "  def eql?(o); false; end\n"
                "end\n"
                "h = {}\n"
                "200.times { |i| h[K.new(i)] = \"x\" * (i & 31) }\n"
                "h.size\n";
            mrb->exc = NULL;
            mrb_load_string(mrb, drv);
            mrb->exc = NULL;
        }
    }

    mrb_close(mrb);
    free(code);
    return 0;
}