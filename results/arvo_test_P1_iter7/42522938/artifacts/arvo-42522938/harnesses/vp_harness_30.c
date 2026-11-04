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
 * H5: mrb_hash_set — the public API where the field-write-barrier is applied
 * to the key only AFTER h_set() returns. During the rebuild inside h_set
 * (ar_set AR_MAX_SIZE conversion / ht_set growth+compress), obj_hash_code
 * re-enters the VM for every key. A user #hash (or String key buffer freed by
 * an incremental sweep) can be collected mid-rebuild -> mrb_byte_hash_step
 * reads freed memory.
 *
 * Route taken here (not used by prior harnesses):
 *   - directly call mrb_hash_set() from C, repeatedly, mixing String keys and
 *     user-object keys whose class defines Ruby-level #hash/#eql?, while the
 *     script-defined code builds strings and runs GC steps.
 *   - cross AR_MAX_SIZE and ib growth thresholds inside a single Hash.
 *
 * The PoC anchor: the whole fuzz buffer is loaded as a Ruby script with the
 * SAME byte-to-API mapping as the reference harness (malloc+NUL, no prefix,
 * no re-encoding), so the recorded PoC still triggers the known path, and
 * mutations explore the new C-driven mrb_hash_set route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* ---- NEW ROUTE: define a class with user-level #hash/#eql? that allocates
       and drives GC while a Hash is rebuilt. This primes the VM so that the
       subsequent C-side mrb_hash_set() re-enters obj_hash_code during a
       table rebuild under GC pressure. ---- */
    mrb_load_string(mrb,
        "GC.start rescue nil\n"
        "class FuzzKey\n"
        "  def initialize(i); @i = i; end\n"
        "  def hash\n"
        "    s = 'x' * 64\n"
        "    (GC.step rescue (GC.start rescue nil))\n"
        "    @i\n"
        "  end\n"
        "  def eql?(o); o.is_a?(FuzzKey) && o.instance_variable_get(:@i) == @i; end\n"
        "  def ==(o); eql?(o); end\n"
        "end\n"
    );
    /* clear any exception from that setup so the exploration below runs clean */
    mrb->exc = NULL;

    /* Build a Hash in C and hammer mrb_hash_set directly — this is the public
       entry point carrying the barrier-ordering assumption (H5). The number of
       insertions is carved from the fuzz bytes and NOT clamped to a safe value,
       so libFuzzer can push it across AR_MAX_SIZE and ib-growth thresholds. */
    {
        mrb_value h = mrb_hash_new(mrb);

        /* carve controlling count from first 2 bytes: full range exposure */
        uint32_t n = 0;
        if (size >= 2) {
            n = ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        } else {
            n = data[0];
        }

        /* fetch the user class defined above (may be NULL if the setup script
           was shadowed by a mutated PoC; guard it) */
        struct RClass *fk = NULL;
        if (mrb_class_defined(mrb, "FuzzKey")) {
            fk = mrb_class_get(mrb, "FuzzKey");
        }

        int ai = mrb_gc_arena_save(mrb);
        for (uint32_t i = 0; i < n; i++) {
            mrb_value key;

            /* interleave three key dialects feeding obj_hash_code:
               - String keys (MRB_TT_STRING fast path, buffer read directly)
               - user-object keys (default branch -> funcall #hash -> VM)
               - fixnum keys (ObjectSpace.count_objects style) */
            switch (i & 3) {
            case 0: {
                /* heap-allocated (non-embedded) String key: large so its buffer
                   is a separate allocation that a sweep can free */
                char buf[40];
                int m = snprintf(buf, sizeof(buf), "fuzz_string_key_%u", (unsigned)i);
                key = mrb_str_new(mrb, buf, m);
                break;
            }
            case 1:
                if (fk) {
                    mrb_value argv[1];
                    argv[0] = mrb_fixnum_value((mrb_int)i);
                    key = mrb_obj_new(mrb, fk, 1, argv);
                    if (mrb->exc) { mrb->exc = NULL; key = mrb_fixnum_value((mrb_int)i); }
                } else {
                    key = mrb_fixnum_value((mrb_int)i);
                }
                break;
            default:
                key = mrb_fixnum_value((mrb_int)i);
                break;
            }

            mrb_hash_set(mrb, h, key, mrb_fixnum_value((mrb_int)i));
            if (mrb->exc) { mrb->exc = NULL; }

            /* keep per-input work bounded */
            if (i > 65535u) break;
            mrb_gc_arena_restore(mrb, ai);
        }
        mrb_gc_arena_restore(mrb, ai);

        /* read a few back to drive obj_hash_code on the lookup path too */
        {
            mrb_value probe = mrb_hash_get(mrb, h, mrb_fixnum_value(0));
            (void)probe;
            if (mrb->exc) { mrb->exc = NULL; }
        }
    }

    /* ---- ANCHOR: feed the raw fuzz bytes to mrb_load_string exactly as the
       reference harness does (malloc+NUL, no prefix, no re-encoding). This
       preserves the recorded PoC's byte-to-API mapping and reaches the known
       ar_set/ht_set rebuild path. ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_string(mrb, code);
            free(code);
        }
    }

    mrb_close(mrb);
    return 0;
}