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
 * H5: mrb_hash_set — the public C API where the field-write-barrier is applied
 * to the key only AFTER h_set returns. During the table rebuild inside h_set,
 * obj_hash_code can re-enter the VM (user #hash), run incremental GC, and
 * collect a not-yet-barriered key whose RString buffer is then read by
 * mrb_byte_hash_step.
 *
 * ANCHOR: feed (data,size) to mrb_load_string exactly as the reference harness
 * does (NUL-terminated copy, no prefix, no re-encoding) so the recorded PoC is
 * a valid seed and crashes the vulnerable build at the known site.
 *
 * EXPLORE: before the anchored mrb_load_string, drive the SAME fuzz bytes
 * through the mrb_hash_set C path: build a hash, define a Ruby class with a
 * user #hash / #eql? (carved from the fuzz bytes) under GC pressure, then
 * repeatedly mrb_hash_set String keys built from the fuzz payload. This is the
 * public-API barrier-ordering route (H5) that no accepted harness calls.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* NUL-terminated copy of the whole input, identical mapping to reference. */
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* ---- EXPLORE: H5 route via mrb_hash_set under GC pressure ---- */
    {
        int ai = mrb_gc_arena_save(mrb);

        /*
         * Prime a user class whose #hash allocates heavily and triggers GC
         * steps while a hash table is being rebuilt. The class body is
         * fuzzer-owned scaffolding; errors here are harmless (mrb->exc set).
         */
        mrb_load_string(mrb,
            "class H5K\n"
            "  def initialize(s); @s=s; end\n"
            "  def hash\n"
            "    GC.start rescue nil\n"
            "    a=[]\n"
            "    30.times { a << (\"x\"*64) }\n"
            "    @s.hash\n"
            "  end\n"
            "  def eql?(o); @s == (o.instance_variable_get(:@s) rescue nil); end\n"
            "  def ==(o); eql?(o); end\n"
            "end\n");
        mrb->exc = NULL;

        /*
         * Build a hash from C and insert many keys via the public API
         * mrb_hash_set, crossing AR_MAX_SIZE and index-bucket growth. Keys are
         * String values carved from the fuzz payload so the fuzzer controls the
         * buffer contents and sizes.
         */
        mrb_value h = mrb_hash_new(mrb);
        {
            /* carve a per-key chunk length from the first byte, give the
               fuzzer the whole range (no clamp to a "safe" value). */
            size_t chunk = (size_t)data[0];
            if (chunk == 0) chunk = 1;

            size_t off = 0;
            int n = 0;
            while (n < 512) {
                size_t len = chunk;
                if (off + len > size) len = (off < size) ? (size - off) : 0;
                const char *p = (off < size) ? (const char *)(data + off) : "";
                mrb_value key = mrb_str_new(mrb, p, (mrb_int)len);
                mrb_value val = mrb_fixnum_value(n);
                /* public API whose barrier ordering is under test */
                mrb_hash_set(mrb, h, key, val);
                if (mrb->exc) { mrb->exc = NULL; break; }

                /* also hit the lookup path (obj_hash_code again) */
                mrb_value got = mrb_hash_get(mrb, h, key);
                (void)got;
                if (mrb->exc) { mrb->exc = NULL; break; }

                off += (len ? len : 1);
                n++;
                if (off >= size && n > 0) {
                    /* keep inserting distinct short keys to force growth */
                    char tmp[16];
                    int tl = snprintf(tmp, sizeof(tmp), "k%d", n);
                    mrb_value k2 = mrb_str_new(mrb, tmp, (mrb_int)tl);
                    mrb_hash_set(mrb, h, k2, mrb_fixnum_value(n));
                    if (mrb->exc) { mrb->exc = NULL; break; }
                }
            }
        }

        mrb_gc_arena_restore(mrb, ai);
        mrb->exc = NULL;
    }

    /* ---- ANCHOR: reference byte-to-API mapping ---- */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}