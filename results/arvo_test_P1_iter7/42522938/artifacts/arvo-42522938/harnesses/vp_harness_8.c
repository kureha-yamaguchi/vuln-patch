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
#include <mruby/array.h>

/*
 * H5: mrb_hash_set — the public C entry point where the key is field-write-
 * barriered only AFTER h_set() returns. During the rebuild inside h_set the
 * key is not yet barriered, so an incremental GC triggered inside obj_hash_code
 * (via a user-defined #hash / #eql?) can collect a key the caller still holds.
 *
 * Route (new): rather than reaching ht_set via Ruby `[]=`, we build a Hash from
 * C with mrb_hash_new() and drive mrb_hash_set() repeatedly in a loop, mixing
 * String keys and user-object keys whose #hash is defined by the fuzzed script.
 * This crosses AR_MAX_SIZE and index-bucket thresholds, forcing ht_init /
 * ea_compress rebuilds while re-entering the VM for each key — the same table
 * rebuild as the PoC, but entered through the C API, not the parser.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* ---- ANCHOR: feed the fuzz bytes to the same API as the reference harness.
     * The PoC was shaped for mrb_load_string; keep that mapping so the recorded
     * seed stays valid. We wrap the script so it can optionally define a class
     * `K` with a custom #hash/#eql?, which is what makes obj_hash_code re-enter
     * the VM when we later use instances as keys. If the fuzz bytes themselves
     * define such methods, that's fine too — this is just a scaffold. */

    /* First run the raw fuzz bytes directly, exactly like the reference harness,
     * so the PoC still triggers its own site through parsing. */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_string(mrb, code);
            free(code);
        }
        /* clear any pending exception so the next phase runs cleanly */
        mrb->exc = NULL;
    }

    /* ---- EXPLORE: open the C-API route into mrb_hash_set.
     * Define a user class whose #hash runs allocation + GC steps, then hammer
     * mrb_hash_set from C with both String and user-object keys. */

    {
        /* A header that plants a Ruby class K defining #hash and #eql? that
         * allocate and poke the GC, driving incremental sweep during rebuild.
         * The fuzzed bytes are spliced in as the *body* of #hash so libFuzzer's
         * mutations vary the allocation / GC behaviour inside the funcall. */
        static const char hdr[] =
            "class K\n"
            "  def initialize(n); @n=n; end\n"
            "  def hash\n"
            "    GC.start rescue nil\n"
            "    s = \"x\" * 64\n";
        static const char mid[] =
            "\n    @n & 0x7fffffff\n"
            "  end\n"
            "  def eql?(o); GC.start rescue nil; o.is_a?(K) && o.instance_variable_get(:@n)==@n; end\n"
            "  def ==(o); eql?(o); end\n"
            "end\n"
            "K\n";

        size_t total = sizeof(hdr) - 1 + size + sizeof(mid) - 1 + 1;
        char *script = (char *)malloc(total);
        if (script) {
            size_t off = 0;
            memcpy(script + off, hdr, sizeof(hdr) - 1); off += sizeof(hdr) - 1;
            /* indent-safe: fuzz bytes go on their own line region; newlines in
             * them just produce more statements inside #hash. */
            memcpy(script + off, data, size); off += size;
            memcpy(script + off, mid, sizeof(mid) - 1); off += sizeof(mid) - 1;
            script[off] = '\0';

            mrb_value klass = mrb_load_string(mrb, script);
            free(script);

            if (!mrb->exc && mrb_type(klass) == MRB_TT_CLASS) {
                int ai = mrb_gc_arena_save(mrb);
                mrb_value hash = mrb_hash_new(mrb);

                /* derive an insertion count from the first bytes — give the
                 * fuzzer the whole range so it can cross AR_MAX_SIZE /
                 * ib_upper_bound thresholds freely. */
                uint32_t n = 0;
                n |= (uint32_t)data[0];
                if (size > 1) n |= ((uint32_t)data[1]) << 8;
                /* keep bounded so the harness stays fast, but wide enough to
                 * force the array-to-hashtable conversion and growth rebuilds. */
                uint32_t count = 8 + (n % 512);

                struct RClass *kc = mrb_class_ptr(klass);

                for (uint32_t i = 0; i < count && mrb->exc == NULL; i++) {
                    mrb_value key;

                    /* alternate key kinds so both the user-#hash branch and the
                     * String fast path of obj_hash_code get exercised during the
                     * same rebuild. */
                    if ((i & 3) == 0) {
                        /* user object key -> obj_hash_code default branch ->
                         * mrb_funcall_argv(#hash) re-enters the VM */
                        mrb_value arg = mrb_int_value(mrb, (mrb_int)i);
                        key = mrb_obj_new(mrb, kc, 1, &arg);
                        if (mrb->exc) break;
                    } else if ((i & 3) == 1) {
                        /* heap-allocated (non-embedded) String key -> str_decref
                         * on sweep frees its buffer; String fast path reads it */
                        char buf[96];
                        int m = (int)(i % 80) + 16;
                        for (int j = 0; j < m; j++) buf[j] = (char)('A' + (j & 31));
                        key = mrb_str_new(mrb, buf, m);
                    } else if ((i & 3) == 2) {
                        key = mrb_int_value(mrb, (mrb_int)(i * 2654435761u));
                    } else {
                        char sb[32];
                        int m = snprintf(sb, sizeof(sb), "k%u", (unsigned)i);
                        key = mrb_str_new(mrb, sb, m);
                    }

                    mrb_value val = mrb_int_value(mrb, (mrb_int)i);

                    /* THE ANCHORED SITE: public API where the barrier ordering
                     * assumption lives. h_set() rebuilds the index and re-hashes
                     * every existing key via obj_hash_code (user #hash + #eql?),
                     * which can run GC and sweep a not-yet-barriered key. */
                    mrb_hash_set(mrb, hash, key, val);

                    /* occasional reads also route through obj_hash_code */
                    if ((i & 7) == 0 && mrb->exc == NULL) {
                        mrb_hash_get(mrb, hash, key);
                    }
                }

                /* merge a second hash to drive another rebuild path */
                if (mrb->exc == NULL) {
                    mrb_value h2 = mrb_hash_new(mrb);
                    for (uint32_t i = 0; i < 32 && mrb->exc == NULL; i++) {
                        mrb_value arg = mrb_int_value(mrb, (mrb_int)(i + count));
                        mrb_value key = mrb_obj_new(mrb, kc, 1, &arg);
                        if (mrb->exc) break;
                        mrb_hash_set(mrb, h2, key, mrb_int_value(mrb, (mrb_int)i));
                    }
                    if (mrb->exc == NULL) {
                        mrb_hash_merge(mrb, hash, h2);
                    }
                }

                mrb_gc_arena_restore(mrb, ai);
            }
            mrb->exc = NULL;
        }
    }

    mrb_close(mrb);
    return 0;
}