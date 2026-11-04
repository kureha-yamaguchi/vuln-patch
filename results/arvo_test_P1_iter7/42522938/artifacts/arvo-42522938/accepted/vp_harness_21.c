#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: ht_set (table-mode hash with holes / compress path).
 *
 * Anchor: feed the PoC bytes to mrb_load_string EXACTLY as the reference
 * harness does (malloc(size+1), copy, NUL-terminate, run as Ruby source).
 * This preserves the recorded PoC's byte-to-API mapping so the seed still
 * crashes the vulnerable build at mrb_byte_hash_step.
 *
 * Exploration: before the anchored load, on a SEPARATE mrb_state we also run
 * a small harness-built Ruby program that drives the table-mode-hash-with-
 * holes rebuild path (ht_set compress branch): fill a hash past AR_MAX_SIZE
 * into table mode, delete many keys to leave holes (size != ea_n_used), then
 * keep inserting keys whose #hash / #eql? allocate and run GC. The fuzz bytes
 * select interleave parameters and the #hash body so libFuzzer mutates the
 * route. This opens the ht_set compress/growth rebuild route distinct from
 * the PoC's steady ht_set_without_ib_adjustment path.
 */

static mrb_state *g_mrb;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- Exploration: ht_set compress/growth rebuild route ---- */
    /* Carve a few control bytes from the front without consuming them from
       the anchor payload (anchor still gets the full original buffer). */
    unsigned fill   = 20 + (data[0] & 0x3f);          /* entries to insert   */
    unsigned del    = (size > 1) ? (data[1] & 0x3f) : 10; /* deletions        */
    unsigned extra  = (size > 2) ? (data[2] & 0x3f) : 16; /* re-inserts       */
    unsigned gcmode = (size > 3) ? (data[3] & 3)    : 1;  /* gc body variant  */

    {
        mrb_state *mrb2 = mrb_open();
        if (mrb2) {
            char buf[1024];
            const char *gcbody;
            switch (gcmode) {
                case 0:  gcbody = "GC.start; @@n+=1; @@n"; break;
                case 1:  gcbody = "GC.start; s=('x'*200); @@n+=s.length; @@n"; break;
                case 2:  gcbody = "100.times{ ('y'*50) }; GC.start; @@n+=1; @@n"; break;
                default: gcbody = "GC.start; (('z'*300)+'q').length; @@n+=1; @@n"; break;
            }
            /* K defines user #hash and #eql? that allocate and run GC while
               the hash index table is being rebuilt. */
            int n = snprintf(buf, sizeof(buf),
                "class K\n"
                "  @@n=0\n"
                "  def initialize(i); @i=i; end\n"
                "  def hash; %s; end\n"
                "  def eql?(o); o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n"
                "end\n"
                "h={}\n"
                "%u.times{|i| h[K.new(i)]=i }\n"   /* cross AR_MAX_SIZE -> HT */
                "%u.times{|i| h.delete(K.new(i)) }\n" /* holes -> compress    */
                "%u.times{|i| h[K.new(1000+i)]=i }\n" /* re-insert -> rebuild  */
                "h.size\n",
                gcbody, fill, del, extra);
            if (n > 0 && n < (int)sizeof(buf)) {
                mrb_load_string(mrb2, buf);
            }
            mrb_close(mrb2);
        }
    }

    /* ---- Anchor: exact reference-harness byte-to-API mapping ---- */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    g_mrb = mrb_open();
    if (g_mrb) {
        mrb_load_string(g_mrb, code);
        mrb_close(g_mrb);
        g_mrb = NULL;
    }
    free(code);
    return 0;
}