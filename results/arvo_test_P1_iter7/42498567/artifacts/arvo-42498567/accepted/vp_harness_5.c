#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3 harness: drive mrb_load_nstring_cxt (a public entry point NOT used by the
 * accepted set) into codegen(NODE_IF/NODE_UNLESS/ternary) -> dispatch, where a
 * literal/foldable condition makes the jump-link chain hold a stale or non-jump
 * position that dispatch() follows out of bounds.
 *
 * Route-in: mrb_load_nstring_cxt + mrbc_context (filename set), which the
 * existing harnesses (plain mrb_load_string, NULL context) do not take.
 *
 * Anchor: the raw fuzz bytes are still fed to the compiler the same way the
 * reference harness does (NUL-terminated copy, no prefix consumed, no
 * re-encoding), so the recorded PoC remains a valid first seed.
 */

static mrb_state *g_mrb = NULL;

/* small set of literal/foldable conditions that exercise the dispatch chain
   via NODE_IF / NODE_UNLESS / ternary in modifier and block form */
static const char *const COND_PREFIX[] = {
    "x = 0 if nil\n",
    "x = 0 unless true\n",
    "y = (false ? 1 : 2)\n",
    "z = 0 if 1*1\n",
    "a = nil; a = 1 if a =~ /q/\n",
    "b = 0; b &= 1 if 0\n",
    "w = 0 while false\n",
    "if nil then 1 else 2 end\n",
    "unless 5 then 7 end\n",
    "r = 1 && nil || 2\n",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            return 0;
        }
    }

    /* Carve a selector byte to pick which literal-condition scaffold to splice
       in front of the fuzz payload. This is an EXPLORATION variant; it does not
       disturb the anchor path below. */
    uint8_t sel = data[0];
    int n_prefix = (int)(sizeof(COND_PREFIX) / sizeof(COND_PREFIX[0]));
    const char *prefix = COND_PREFIX[sel % n_prefix];

    /* ------- Variant run: literal-condition scaffold + fuzz payload ------- */
    {
        size_t plen = strlen(prefix);
        /* payload is everything after the selector byte */
        const uint8_t *payload = data + 1;
        size_t payload_len = size - 1;

        char *buf = (char *)malloc(plen + payload_len + 1);
        if (buf != NULL) {
            memcpy(buf, prefix, plen);
            if (payload_len > 0) {
                memcpy(buf + plen, payload, payload_len);
            }
            buf[plen + payload_len] = '\0';

            mrbc_context *c = mrbc_context_new(g_mrb);
            if (c != NULL) {
                mrbc_filename(g_mrb, c, "h3_variant.rb");
                mrb_load_nstring_cxt(g_mrb, buf, plen + payload_len, c);
                mrbc_context_free(g_mrb, c);
            }
            if (g_mrb->exc) {
                g_mrb->exc = NULL;
            }
            free(buf);
        }
    }

    /* ------- Anchor run: EXACT reference byte-to-API mapping ------- */
    {
        char *code = (char *)malloc(size + 1);
        if (code != NULL) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_string(g_mrb, code);
            if (g_mrb->exc) {
                g_mrb->exc = NULL;
            }
            free(code);
        }
    }

    return 0;
}