#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * H2 harness: short-circuit boolean expressions and op-assign (NODE_AND /
 * NODE_OR / NODE_OP_ASGN ||= &&=), deeply nested, with literal operands.
 *
 * Root cause under test: dispatch() walks a jump-link chain built by
 * genjmp2(JMPIF/JMPNOT) and follows a stored 16-bit link without validating
 * that pos0 is still a live jump operand inside s->iseq. Peephole folding of a
 * constant/foldable left operand can leave stale links; nested short-circuit
 * chains then make dispatch()/dispatch_linked() read out of bounds.
 *
 * Direct route: feed Ruby source to mrb_load_string (same bytes->API mapping
 * as the reference harness), then also drive the SAME parsed text through a
 * no_exec compile path (mrbc_context with no_exec + dump_result) so codegen
 * runs again under a different context state (lv/peephole), opening a second
 * route into dispatch that the plain mrb_load_string path does not take.
 *
 * To seat the fuzzer inside the right dialect, we prepend a small scaffold of
 * short-circuit / op-assign operators built from a few carved control bytes,
 * then splice the raw fuzz payload in as the operand text. The whole range of
 * the control bytes is given to the fuzzer (no clamping to "safe" values);
 * the recorded PoC still flows through as the payload tail so it remains a
 * valid seed.
 */

static mrb_state *g_mrb;

/* short-circuit / op-assign connectors; the carved byte selects one */
static const char *const connectors[] = {
    " || ",
    " && ",
    " || nil || ",
    " && true && ",
    " or ",
    " and ",
};
#define NCONN (sizeof(connectors) / sizeof(connectors[0]))

/* op-assign operators to wrap the payload in */
static const char *const opasgn[] = {
    "x ||= ",
    "x &&= ",
    "x += ",
    "x &= ",
    "@y ||= ",
    "$z &&= ",
};
#define NOP (sizeof(opasgn) / sizeof(opasgn[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3) {
        return 0;
    }

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            return 0;
        }
    }

    /* carve control bytes (whole range handed to the fuzzer) */
    uint8_t cb_conn  = data[0];
    uint8_t cb_depth = data[1];
    uint8_t cb_op    = data[2];

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    unsigned conn_idx = cb_conn % NCONN;
    unsigned op_idx   = cb_op % NOP;
    unsigned depth    = (cb_depth % 12) + 1; /* 1..12 nesting levels */

    const char *conn = connectors[conn_idx];
    const char *op   = opasgn[op_idx];
    size_t conn_len  = strlen(conn);
    size_t op_len    = strlen(op);

    /*
     * Build:
     *   <op> ( <payload> <conn> <payload> <conn> ... )
     * i.e. a deeply-nested short-circuit / op-assign expression whose operands
     * are the fuzzed payload text. Keep allocation bounded and modest.
     */
    size_t total = op_len + 1 /* '(' */
                 + (size_t)depth * (payload_len + conn_len)
                 + 2 /* ')' + NUL */
                 + 1;

    char *code = (char *)malloc(total);
    if (code == NULL) {
        return 0;
    }

    size_t pos = 0;
    memcpy(code + pos, op, op_len); pos += op_len;
    code[pos++] = '(';
    for (unsigned d = 0; d < depth; d++) {
        if (payload_len) {
            memcpy(code + pos, payload, payload_len);
            pos += payload_len;
        }
        if (d + 1 < depth) {
            memcpy(code + pos, conn, conn_len);
            pos += conn_len;
        }
    }
    code[pos++] = ')';
    code[pos] = '\0';

    /* Route 1: ordinary load+exec (mrb_load_string -> ... -> codegen -> dispatch) */
    mrb_load_string(g_mrb, code);

    /* Route 2: compile-only of the SAME text through a context that forces the
     * dump path, re-running codegen with different context/peephole state. */
    {
        mrbc_context *c = mrbc_context_new(g_mrb);
        if (c) {
            c->no_exec = 1;
            c->dump_result = 1;
            mrb_load_string_cxt(g_mrb, code, c);
            mrbc_context_free(g_mrb, c);
        }
    }

    /* Route 3: also feed the raw payload unwrapped so the recorded PoC flows
     * through unchanged (keeps it a valid seed for THIS harness). */
    {
        char *raw = (char *)malloc(payload_len + 1);
        if (raw) {
            if (payload_len) memcpy(raw, payload, payload_len);
            raw[payload_len] = '\0';
            mrb_load_string(g_mrb, raw);
            free(raw);
        }
    }

    free(code);

    /* keep the GC arena from growing unbounded across iterations */
    mrb_gc_arena_restore(g_mrb, 0);
    g_mrb->exc = NULL;

    return 0;
}