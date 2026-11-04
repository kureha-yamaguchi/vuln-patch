#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* H2: NODE_AND / NODE_OR / NODE_OP_ASGN (||=, &&=) deeply nested with
 * literal operands drive genjmp2(JMPIF/JMPNOT) chains that dispatch()
 * walks.  A peephole fold on a constant left operand can leave a stale
 * link.  We build such a scaffold from the fuzz bytes and run it first
 * through a context-configured load path (mrb_load_nstring_cxt with a
 * filename + no_exec), then replay the raw PoC bytes exactly the way the
 * reference harness does so the recorded anchor still fires on the
 * vulnerable build. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- NEW ROUTE: build an H2 short-circuit/op-assign variant and run
     * it through mrb_load_nstring_cxt with a configured mrbc_context. ---- */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "h2_fuzz.rb");
                c->no_exec = TRUE;           /* compile-only: codegen runs, VM does not */
                c->dump_result = FALSE;

                /* Carve nesting depth from the first byte, give libFuzzer the
                 * full range (no clamp to a "safe" value). */
                unsigned depth = (unsigned)data[0];

                /* The remaining bytes become the literal operands / tail that
                 * shape the AST and the peephole state. */
                const uint8_t *payload = data + 1;
                size_t plen = size - 1;

                /* Compose a Ruby source string: nested ||= / &&= / and / or
                 * chains whose operands are foldable literals, so genjmp2
                 * folds and the dispatch chain can go stale. */
                size_t cap = plen + (size_t)depth * 24 + 256;
                char *src = (char *)malloc(cap + 1);
                if (src) {
                    size_t o = 0;
                    unsigned i;
                    /* local that receives the op-assign chain */
                    const char *pre = "x=nil\n";
                    memcpy(src + o, pre, strlen(pre)); o += strlen(pre);

                    for (i = 0; i < depth && o + 24 < cap; i++) {
                        /* alternate ||= / &&= with literal operands, nested
                         * short-circuit boolean expressions */
                        const char *frag;
                        switch (payload[i % (plen ? plen : 1)] & 3) {
                            case 0: frag = "x||=1&&nil||1*1\n"; break;
                            case 1: frag = "x&&=true||false&&1\n"; break;
                            case 2: frag = "x||=(nil and 1 or 2)\n"; break;
                            default: frag = "x&&=(1*1 or false)&&1\n"; break;
                        }
                        size_t fl = strlen(frag);
                        if (o + fl >= cap) break;
                        memcpy(src + o, frag, fl); o += fl;
                    }

                    /* splice a slice of the raw fuzz payload into the tail so
                     * the fuzzer's mutations drive the lexer/AST shape too */
                    {
                        size_t room = (o < cap) ? (cap - o) : 0;
                        size_t take = plen < room ? plen : room;
                        if (take) { memcpy(src + o, payload, take); o += take; }
                    }
                    src[o] = '\0';

                    mrb_load_nstring_cxt(mrb, src, o, c);
                    free(src);
                }

                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
    }

    /* ---- ANCHOR: replay the raw PoC bytes with the EXACT reference
     * byte-to-API mapping so the recorded crash still fires. ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_state *mrb = mrb_open();
            if (mrb) {
                mrb_load_string(mrb, code);
                mrb_close(mrb);
            }
            free(code);
        }
    }

    return 0;
}