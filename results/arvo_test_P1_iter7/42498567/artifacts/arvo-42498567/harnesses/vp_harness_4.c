#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: codegen(NODE_IF/NODE_UNLESS/ternary) -> dispatch, via a NEW ROUTE.
 *
 * The accepted set reaches dispatch only through mrb_load_string (no context).
 * This harness opens a different public entry point: mrb_load_nstring_cxt with
 * a live mrbc_context (filename set), which is NOT exercised by any accepted
 * harness. The same codegen->dispatch region is driven, but through the
 * context-carrying compile path (mrbc_context_new / set_filename / keep_lv).
 *
 * To preserve the recorded PoC's byte-to-API mapping, the raw fuzz bytes are
 * passed verbatim (NUL-terminated copy, no prefix, no re-encoding) exactly the
 * way the reference harness feeds mrb_load_string. The PoC therefore still
 * reaches codegen and the known dispatch walk.
 *
 * Exploration: in addition to the verbatim run, when a leading control byte
 * selects it, we also wrap the fuzz bytes in an if/unless/ternary conditional
 * whose condition is a literal (nil/true/false/integer) or a peephole-foldable
 * expression (1*1, x=~y, &=). That drives THIS site (NODE_IF with a foldable
 * condition) with fuzzer-controlled branch bodies, hunting the sibling where
 * genjmp2 rewinds pc and leaves a stale link in the dispatch chain.
 */

static mrb_state *g_mrb;

static void ensure_init(void) {
    if (!g_mrb) {
        g_mrb = mrb_open();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    ensure_init();
    if (!g_mrb) {
        return 0;
    }
    mrb_state *mrb = g_mrb;

    /* --- ANCHOR: feed the PoC bytes verbatim, exactly like the reference
     *     harness does for mrb_load_string, but through the context-carrying
     *     public entry point mrb_load_nstring_cxt (a route the accepted set
     *     does not take). ---------------------------------------------------- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';

            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "fuzz.rb");
                /* same bytes, same length, no prefix: PoC mapping preserved */
                mrb_load_nstring_cxt(mrb, code, size, c);
                mrbc_context_free(mrb, c);
            } else {
                /* fall back to the plain path so the PoC still triggers */
                mrb_load_nstring(mrb, code, size);
            }
            free(code);
        }
    }

    /* --- EXPLORE: H3 variant. Carve a selector byte and wrap the remaining
     *     fuzz bytes in an if/unless/ternary with a foldable literal condition.
     *     This drives NODE_IF/NODE_UNLESS -> genjmp_if/jmpnot -> dispatch with
     *     a condition that the jump generator may fold, so the returned pos may
     *     not be a real jump operand (the stated root cause for this site).
     *     The fuzzer owns both the condition selector and the branch bodies. -- */
    {
        uint8_t sel = data[0];
        const uint8_t *body = data + 1;
        size_t bodylen = size - 1;

        /* foldable / literal conditions covering the H3 surface */
        static const char *const conds[] = {
            "nil",
            "true",
            "false",
            "1",
            "1*1",
            "0",
            "(1 =~ 2)",
            "(nil && true)",
            "(false || 1)",
        };
        /* conditional templates: modifier if/unless, block if/unless, ternary */
        int which_cond = conds_count_sel(sel, (int)(sizeof(conds) / sizeof(conds[0])));
        int which_form = (sel >> 4) & 0x7;

        const char *cond = conds[which_cond];

        /* Build: <wrapped source>.  Keep it small and fast. */
        size_t cap = bodylen + 256;
        char *src = (char *)malloc(cap + 1);
        if (src) {
            char *bodybuf = (char *)malloc(bodylen + 1);
            if (bodybuf) {
                memcpy(bodybuf, body, bodylen);
                bodybuf[bodylen] = '\0';

                int n = -1;
                switch (which_form) {
                case 0:
                    n = snprintf(src, cap + 1, "if %s\n%s\nend\n", cond, bodybuf);
                    break;
                case 1:
                    n = snprintf(src, cap + 1, "unless %s\n%s\nend\n", cond, bodybuf);
                    break;
                case 2:
                    n = snprintf(src, cap + 1, "if %s\n%s\nelse\n%s\nend\n",
                                 cond, bodybuf, bodybuf);
                    break;
                case 3:
                    n = snprintf(src, cap + 1, "(%s) ? (%s) : (nil)\n", cond, bodybuf);
                    break;
                case 4:
                    n = snprintf(src, cap + 1, "%s if %s\n", bodybuf, cond);
                    break;
                case 5:
                    n = snprintf(src, cap + 1, "%s unless %s\n", bodybuf, cond);
                    break;
                case 6:
                    n = snprintf(src, cap + 1,
                                 "if %s\nif %s\n%s\nend\nend\n", cond, cond, bodybuf);
                    break;
                default:
                    n = snprintf(src, cap + 1,
                                 "x = %s\nx &&= (%s)\nx ||= (%s)\n", cond, cond, bodybuf);
                    break;
                }

                if (n > 0) {
                    mrbc_context *c2 = mrbc_context_new(mrb);
                    if (c2) {
                        mrbc_filename(mrb, c2, "fuzz_if.rb");
                        mrb_load_string_cxt(mrb, src, c2);
                        mrbc_context_free(mrb, c2);
                    } else {
                        mrb_load_string(mrb, src);
                    }
                }
                free(bodybuf);
            }
            free(src);
        }
    }

    /* keep the shared mrb_state alive across inputs; do not close it here */
    return 0;
}

/* tiny helper kept out of the hot path's header noise */
static int conds_count_sel(uint8_t sel, int n) {
    if (n <= 0) return 0;
    return (int)(sel % (unsigned)n);
}