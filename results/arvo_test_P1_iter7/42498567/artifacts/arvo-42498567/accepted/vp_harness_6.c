#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H4: begin/rescue with multiple rescue clauses and class lists (incl *splat).
 *
 * Root cause: dispatch()/dispatch_linked() walk the JMPIF-per-class chain
 * (pos2) and the JMP chain (exend/pos1) built in codegen(NODE_RESCUE) without
 * verifying each link still points at a live jump operand inside s->iseq.
 * When a rescue-class value is a literal / foldable expression, the peephole
 * rewinding in genjmp2 can leave a stale link; the chain walk then reads OOB.
 *
 * Route NOT used by earlier harnesses:
 *   - drives the fuzz bytes through mrb_load_nstring() (public entry point
 *     reaching mrb_load_exec -> mrb_generate_code -> codegen), which no
 *     accepted harness calls, BEFORE the anchored mrb_load_string() path.
 *   - wraps the fuzz bytes inside a begin/rescue container so the compiler
 *     starts inside NODE_RESCUE's chain-walking branch instead of having to
 *     rediscover it, exercising dispatch_linked(pos2/exend).
 *
 * The container header/footer bytes are fixed; the fuzzer owns the clause
 * region spliced into the middle, so mutations vary the rescue class lists.
 */

static mrb_state *get_mrb(void) {
    /* Fresh state per input is simplest and safe; keep work small. */
    return mrb_open();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- Route 1: raw fuzz bytes through mrb_load_nstring (new entry) ----
     * This lets libFuzzer explore the codegen region directly with the exact
     * PoC-shaped bytes, via a public API no accepted harness touches.
     */
    {
        mrb_state *mrb = get_mrb();
        if (mrb) {
            mrb_load_nstring(mrb, (const char *)data, size);
            mrb_close(mrb);
        }
    }

    /* ---- Route 2: splice fuzz bytes into a begin/rescue container ----
     * Build:  begin;<P>;rescue <P>,*b,StandardError => e;<P>;rescue;<P>;else;<P>;end
     * where <P> is the fuzz payload. This forces codegen into NODE_RESCUE,
     * building multi-clause pos2/exend chains whose links dispatch_linked walks.
     * The rescue class list deliberately mixes a splat and a literal/const so a
     * peephole fold on a class expression can leave a stale chain link.
     */
    {
        static const char pre[]  = "begin\n";
        static const char mid1[] = "\nrescue ";
        static const char mid2[] = ",*b,StandardError => e\n";
        static const char mid3[] = "\nrescue\n";
        static const char mid4[] = "\nelse\n";
        static const char post[] = "\nend\n";

        size_t total = (sizeof(pre) - 1)
                     + size                       /* body */
                     + (sizeof(mid1) - 1)
                     + size                       /* rescue class list head */
                     + (sizeof(mid2) - 1)
                     + size                       /* rescue body */
                     + (sizeof(mid3) - 1)
                     + size                       /* second rescue body */
                     + (sizeof(mid4) - 1)
                     + size                       /* else body */
                     + (sizeof(post) - 1)
                     + 1;                         /* NUL */

        char *code = (char *)malloc(total);
        if (code) {
            size_t off = 0;
            #define APPEND_LIT(L) do { memcpy(code + off, (L), sizeof(L) - 1); off += sizeof(L) - 1; } while (0)
            #define APPEND_BUF() do { memcpy(code + off, data, size); off += size; } while (0)

            APPEND_LIT(pre);
            APPEND_BUF();          /* begin body */
            APPEND_LIT(mid1);
            APPEND_BUF();          /* first element of rescue class list */
            APPEND_LIT(mid2);
            APPEND_BUF();          /* first rescue clause body */
            APPEND_LIT(mid3);
            APPEND_BUF();          /* bare rescue body */
            APPEND_LIT(mid4);
            APPEND_BUF();          /* else body */
            APPEND_LIT(post);

            code[off] = '\0';

            #undef APPEND_LIT
            #undef APPEND_BUF

            mrb_state *mrb = get_mrb();
            if (mrb) {
                mrb_load_string(mrb, code);
                mrb_close(mrb);
            }
            free(code);
        }
    }

    return 0;
}