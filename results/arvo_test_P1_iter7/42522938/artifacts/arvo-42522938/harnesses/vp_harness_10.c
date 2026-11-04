#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H5: mrb_hash_set — the public API where the write-barrier ordering
 * assumption lives.  mrb_hash_set field-write-barriers the key only AFTER
 * h_set returns; during the rebuild inside h_set the key is not yet
 * barriered, so an incremental GC inside obj_hash_code (user #hash) can
 * collect a key the caller still holds.
 *
 * ANCHOR: feed the PoC bytes to mrb_load_string exactly like the reference
 * harness (byte-for-byte, NUL terminated, no prefix) so the recorded PoC
 * still reaches the known crash site on the vulnerable build.
 *
 * EXPLORE: before the anchored load, run a fuzzer-owned Ruby script that
 * drives Hash#store / ObjectSpace.count_objects / []= with user-defined
 * #hash and #eql? under heavy allocation + GC pressure, so on the fixed
 * build the whole harness runs and the fuzzer explores the mrb_hash_set
 * route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- EXPLORE route: drive mrb_hash_set via Ruby store/[]=/count_objects
     *      with user #hash/#eql? under GC pressure. Fuzzer-owned script that
     *      incorporates the fuzz bytes as a seed count so mutations vary the
     *      table size and threshold crossings. ---- */
    {
        /* carve a controlling count from the first bytes: number of entries
         * inserted into one Hash, which decides AR_MAX_SIZE conversion and
         * index-bucket growth thresholds. Give libFuzzer the whole range. */
        unsigned n = 0;
        n |= (unsigned)data[0];
        if (size > 1) n |= ((unsigned)data[1]) << 8;
        /* do not clamp to a "safe" value; just bound buffer formatting */

        char script[1024];
        int len = snprintf(script, sizeof(script),
            "class K\n"
            "  def initialize(i) @i=i end\n"
            "  def hash\n"
            "    s = 'x' * 4096\n"       /* allocation volume inside #hash */
            "    GC.start\n"            /* drive incremental sweep mid-rebuild */
            "    @i & 7\n"             /* collisions force probing/re-hash */
            "  end\n"
            "  def eql?(o) o.is_a?(K) && o.instance_variable_get(:@i)==@i end\n"
            "  alias == eql?\n"
            "end\n"
            "h = {}\n"
            "n = %u %% 4096\n"
            "n.times { |i| h.store(K.new(i), 'v'*64) }\n"   /* Hash#store path */
            "n.times { |i| h[K.new(i)] = i }\n"             /* []= path */
            "(n/3).times { |i| h.delete(K.new(i*3)) }\n"    /* holes -> compress */
            "n.times { |i| h.store(K.new(i), i) }\n"        /* rebuild after holes */
            "ObjectSpace.count_objects(h) rescue nil\n"     /* C mrb_hash_set path */
            "h.size\n",
            n);

        if (len > 0 && (size_t)len < sizeof(script)) {
            mrb_state *mrb = mrb_open();
            if (mrb) {
                mrb_load_string(mrb, script);
                mrb_close(mrb);
            }
        }
    }

    /* ---- ANCHOR: reference harness byte-to-API mapping, verbatim. ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) {
            return 0;
        }
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    return 0;
}