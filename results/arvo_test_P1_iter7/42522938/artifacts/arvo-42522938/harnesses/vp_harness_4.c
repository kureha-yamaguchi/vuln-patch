#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/value.h>
#include <mruby/array.h>

/*
 * H3: ht_set_without_ib_adjustment via Hash#store, then re-enter the
 * table-rebuild / obj_hash_code machinery through the public hash APIs
 * mrb_hash_merge and mrb_hash_get (not exercised by any accepted harness).
 *
 * Anchor: the whole (data,size) is passed to mrb_load_string exactly as the
 * reference harness does (malloc(size+1), memcpy, NUL terminate) so the
 * recorded PoC remains a valid seed and reproduces the known crash at the
 * anchored call. The exploration (store-driven prelude + merge/get) runs on
 * the FIXED build, where the anchor no longer crashes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /*
     * EXPLORATION PRELUDE (runs before the anchored load on the fixed build,
     * since the fuzzer will present non-crashing mutations there too):
     *
     * Define user classes whose #hash / #eql? run GC, then force a hash out of
     * array mode into table mode via Hash#store, crossing AR_MAX_SIZE and the
     * ib growth / compaction thresholds. This drives ht_set ->
     * ht_set_without_ib_adjustment -> ib_it_init -> obj_hash_code ->
     * mrb_funcall_argv while the index table is half rebuilt -- the exact H3
     * site. Keys are heap (non-embedded) Strings whose buffers str_decref can
     * free on an incremental sweep triggered inside the user #hash.
     */
    {
        const char *prelude =
            "class K\n"
            "  def initialize(i); @i = i; @s = (\"x\" * 64) + i.to_s; end\n"
            "  def hash; GC.start; (\"k\" * 128); @i % 97; end\n"
            "  def eql?(o); GC.start; o.is_a?(K) && o.instance_variable_get(:@i) == @i; end\n"
            "end\n"
            "def build_store(n)\n"
            "  h = {}\n"
            "  i = 0\n"
            "  while i < n\n"
            "    h.store(K.new(i), (\"v\" * 32) + i.to_s)\n"  /* Hash#store = H3 entry */
            "    i += 1\n"
            "  end\n"
            "  # create holes so size != ea_n_used -> compress/rebuild branch\n"
            "  j = 0\n"
            "  while j < n\n"
            "    h.delete(K.new(j)) if j % 3 == 0\n"
            "    j += 1\n"
            "  end\n"
            "  k = n\n"
            "  while k < n + 32\n"
            "    h.store(K.new(k), k)\n"            /* forces compaction + ht_init */
            "    k += 1\n"
            "  end\n"
            "  h\n"
            "end\n"
            "begin\n"
            "  ha = build_store(40)\n"              /* > AR_MAX_SIZE, into table mode */
            "  hb = build_store(48)\n"
            "  ha.merge(hb)\n"                       /* re-inserts keys => rebuild */
            "  ha[K.new(5)]\n"                       /* Hash#[] -> obj_hash_code */
            "rescue => e\n"
            "end\n";

        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            mrb_load_string_cxt(mrb, prelude, c);
            mrbc_context_free(mrb, c);
        } else {
            mrb_load_string(mrb, prelude);
        }
        /* clear any exception so the anchored load starts clean */
        mrb->exc = NULL;
    }

    /*
     * NEW ROUTE via public C hash API: build a hash entirely from the fuzzed
     * script (its top-level expression value), then drive it through
     * mrb_hash_merge and mrb_hash_get -- both in the touched region's call
     * graph (mrb_hash_merge -> h_set -> ht_set, mrb_hash_get -> obj_hash_code)
     * and NOT called by any accepted harness. We do this on a wrapper script
     * so the fuzzed bytes shape the hash contents / keys.
     */
    {
        /* Wrap the fuzzed code so its result is available as a hash-building
         * block; if it does not produce a hash we fall back to an empty one. */
        size_t wlen = size + 256;
        char *wrapped = (char *)malloc(wlen + 1);
        if (wrapped) {
            /* "h = begin\n <fuzz> \nrescue; nil end\n h = {} unless h.is_a?(Hash)\n h" */
            int off = snprintf(wrapped, wlen + 1, "h = begin\n");
            if (off > 0 && (size_t)off < wlen) {
                size_t rem = wlen - (size_t)off;
                size_t cp = size < rem ? size : rem;
                memcpy(wrapped + off, data, cp);
                size_t pos = (size_t)off + cp;
                const char *tail =
                    "\nrescue; nil end\nh = {} unless h.is_a?(Hash)\nh";
                size_t tlen = strlen(tail);
                if (pos + tlen <= wlen) {
                    memcpy(wrapped + pos, tail, tlen);
                    wrapped[pos + tlen] = '\0';

                    mrbc_context *c2 = mrbc_context_new(mrb);
                    mrb_value hv;
                    if (c2) {
                        hv = mrb_load_string_cxt(mrb, wrapped, c2);
                        mrbc_context_free(mrb, c2);
                    } else {
                        hv = mrb_load_string(mrb, wrapped);
                    }
                    if (!mrb->exc && mrb_hash_p(hv)) {
                        /* second hash to merge in */
                        mrb_value h2 = mrb_hash_new(mrb);
                        mrb_int i;
                        for (i = 0; i < 48; i++) {
                            mrb_value k = mrb_str_new(mrb, (const char *)data,
                                                      size < 64 ? size : 64);
                            mrb_value v = mrb_fixnum_value(i);
                            mrb_hash_set(mrb, h2, k, v);  /* public mrb_hash_set */
                        }
                        mrb_hash_merge(mrb, hv, h2);       /* NEW ROUTE */
                        mrb_value lk = mrb_str_new(mrb, (const char *)data,
                                                   size < 32 ? size : 32);
                        mrb_hash_get(mrb, hv, lk);         /* NEW ROUTE */
                    }
                    mrb->exc = NULL;
                }
            }
            free(wrapped);
        }
    }

    /* ---- ANCHORED CALL: exact reference mapping, reproduces known site ---- */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}