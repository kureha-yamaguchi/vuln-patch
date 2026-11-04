#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: short-circuit boolean / op-assign chains driven through the codegen
 * dispatch/dispatch_linked jump-link walk.
 *
 * ANCHOR: feed (data,size) to mrb_load_string exactly as the reference
 * harness does (NUL-terminated copy of the raw bytes, no prefix, no
 * re-encoding) so the recorded PoC still reaches dispatch() unchanged.
 *
 * EXPLORE: after the raw anchor run, wrap the SAME bytes in short-circuit /
 * op-assign scaffolds (NODE_AND/NODE_OR/NODE_OP_ASGN with literal operands
 * and modifier forms) so the fuzzer's mutations drive the genjmp2-built
 * link chains that dispatch() walks without validating.
 */

static mrb_state *get_mrb(void) {
    /* Fresh state per input keeps codegen scope clean; cheap enough. */
    return mrb_open();
}

static void run_src(const char *src) {
    mrb_state *mrb = get_mrb();
    if (!mrb) return;
    mrb_load_string(mrb, src);
    mrb_close(mrb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* --- ANCHOR: exact reference mapping, so the seeded PoC triggers --- */
    char *code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    run_src(code);
    free(code);

    /* Cap exploration work so execs/sec stays high. */
    if (size > 4096) {
        return 0;
    }

    /* Build a scaffold-wrapped variant that forces the same bytes through
     * short-circuit boolean / op-assign jump-link chains. We splice the raw
     * fuzz bytes into the expression position where literals/foldable
     * operands live, so the fuzzer owns the operand text and nesting. */
    {
        /* carve a small nesting-depth control from the first byte */
        unsigned depth = (unsigned)(data[0] & 0x07); /* 0..7 */

        /* The payload we splice: the raw bytes (NUL-terminated copy). */
        char *payload = (char *)malloc(size + 1);
        if (!payload) return 0;
        memcpy(payload, data, size);
        payload[size] = '\0';

        /* Prefix/suffix templates that build NODE_AND/NODE_OR/NODE_OP_ASGN
         * chains around the payload with literal operands and modifiers.
         * Nested short-circuit with a constant left operand exercises the
         * peephole/genjmp2 folding that can leave stale links. */
        static const char *pre[] = {
            "x = nil || nil && ",
            "x ||= 1*1 && ",
            "x &&= nil || ",
            "x = (true and false) or ",
            "x = 1 =~ nil || ",
        };
        static const char *suf[] = {
            " || nil\n",
            " && 1*1\n",
            " or true\n",
            " and nil\n",
            " =~ nil\n",
        };

        unsigned sel = (unsigned)(data[size >> 1] % 5u);
        const char *P = pre[sel];
        const char *S = suf[sel];

        size_t plen = strlen(P);
        size_t slen = strlen(S);

        /* Total: for each depth level we wrap in parens + a short-circuit op.
         * Keep bound modest. */
        size_t wrap_each = 6; /* "(  || " style wrappers */
        size_t total = plen + slen + size + 1 + depth * (wrap_each * 2) + 16;

        char *buf = (char *)malloc(total);
        if (!buf) { free(payload); return 0; }

        size_t pos = 0;
        pos += (size_t)snprintf(buf + pos, total - pos, "%s", P);
        for (unsigned d = 0; d < depth && pos + 4 < total; d++) {
            pos += (size_t)snprintf(buf + pos, total - pos, "(nil||");
        }
        /* splice payload but avoid embedded NULs breaking the string:
         * copy byte-by-byte, stopping at NUL (already NUL-terminated copy) */
        {
            size_t i = 0;
            for (; payload[i] != '\0' && pos + 1 < total; i++) {
                char c = payload[i];
                /* keep it as source text; newlines/comments are fine */
                buf[pos++] = c;
            }
            buf[pos] = '\0';
        }
        for (unsigned d = 0; d < depth && pos + 2 < total; d++) {
            if (pos + 1 < total) buf[pos++] = ')';
        }
        buf[pos] = '\0';
        if (pos + slen + 1 < total) {
            memcpy(buf + pos, S, slen);
            pos += slen;
            buf[pos] = '\0';
        }

        run_src(buf);

        free(buf);
        free(payload);
    }

    return 0;
}