#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: ht_set_without_ib_adjustment via Hash#store.
 *
 * Anchor: feed the whole (data,size) buffer to mrb_load_string exactly as
 * the reference harness does -- this preserves the PoC byte-to-API mapping
 * so the seeded PoC still reaches mrb_byte_hash_step through the known path.
 *
 * Exploration: before the anchor, drive the SAME fuzz bytes through a
 * DIFFERENT public entry point (mrb_load_string_cxt + a dedicated
 * mrbc_context, neither used by the accepted set as a context-carrying
 * route here) wrapped in a Ruby scaffold that uses Hash#store with user
 * keys whose #hash / #eql? run GC during table-mode insertion. This opens
 * the Hash#store (ht_set_without_ib_adjustment) route rather than []=.
 */

static mrb_bool g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- EXPLORATION: Hash#store route through mrb_load_string_cxt ---- */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *cxt = mrbc_context_new(mrb);
            if (cxt) {
                /*
                 * Scaffold: a user class whose #hash/#eql? allocate and run
                 * incremental GC steps, then store many such keys into a
                 * single hash via Hash#store so the table converts to HT mode
                 * and rebuilds its index while re-hashing live-but-unbarriered
                 * keys. The fuzzed bytes are spliced in to vary the method
                 * bodies / counts the fuzzer drives.
                 */
                static const char *prefix =
                    "GC.start rescue nil\n"
                    "class K\n"
                    "  def initialize(i) @i=i; @s=(\"x\"*300) end\n"
                    "  def hash\n"
                    "    GC.start rescue nil\n"
                    "    t=(\"y\"*500)\n"
                    "    (@i & 0xff)\n"
                    "  end\n"
                    "  def eql?(o) GC.start rescue nil; self.class==o.class && @i==o.instance_variable_get(:@i) end\n"
                    "  def ==(o) eql?(o) end\n"
                    "end\n"
                    "h={}\n"
                    "n=0\n"
                    "begin\n"
                    "  (0...40).each do |i|\n"
                    "    h.store(K.new(i), i)\n"
                    "    h.store(\"s#{i}\"*20, i)\n"
                    "    h.delete(K.new(i-1)) if i>0\n"
                    "    GC.start rescue nil\n"
                    "    n+=1\n"
                    "  end\n"
                    "rescue => e\n"
                    "end\n"
                    "# fuzz payload follows as a comment-driven tail:\n";

                size_t plen = strlen(prefix);
                /* copy fuzz bytes verbatim after the scaffold so the mutator
                 * can grow new Ruby from them; keep them NUL-safe. */
                char *script = (char *)malloc(plen + size + 2);
                if (script) {
                    memcpy(script, prefix, plen);
                    memcpy(script + plen, data, size);
                    script[plen + size] = '\n';
                    script[plen + size + 1] = '\0';

                    mrb_load_nstring_cxt(mrb, script, plen + size + 1, cxt);

                    free(script);
                }
                mrbc_context_free(mrb, cxt);
            }
            mrb_close(mrb);
        }
    }

    (void)g_inited;

    /* ---- ANCHOR: exact reference byte-to-API mapping ---- */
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