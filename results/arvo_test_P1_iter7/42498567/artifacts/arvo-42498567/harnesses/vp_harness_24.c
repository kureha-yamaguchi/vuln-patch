#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: short-circuit boolean / op-assign chains (NODE_AND / NODE_OR / NODE_OP_ASGN)
 * drive codegen -> genjmp2(JMPIF/JMPNOT) -> dispatch / dispatch_linked.
 *
 * NEW ROUTE (vs accepted set): this harness reaches mrb_generate_code via the
 * mrbc_context-driven no_exec path (mrb_load_nstring_cxt with c->no_exec = TRUE)
 * so compilation runs but the VM does not, and it also exercises the
 * mrb_load_string generic path. It additionally calls mrbc_context_new /
 * mrbc_filename (filename-carrying context) which shapes debug_info/filename_index
 * handling inside codegen (the s->filename_index branch) along a route the
 * generic reference harness never drives.
 *
 * The fuzzer owns the operand literals and nesting: we splice the raw fuzz bytes
 * (the PoC's exact bytes-to-API mapping: NUL-terminated copy, no re-encoding)
 * into a short-circuit / op-assign scaffold so the compiler starts inside the
 * NODE_AND/NODE_OR/NODE_OP_ASGN dialect, then let mutation drive the chain walk.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* One control byte selects the short-circuit scaffold; rest is payload. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /*
     * Build a Ruby source that wraps the fuzzer-owned payload inside a
     * short-circuit / op-assign construct whose operands may be literals,
     * so genjmp2 peephole folding can leave stale links for dispatch to walk.
     *
     * The payload is spliced verbatim (same bytes-to-API mapping as the PoC):
     * the recorded PoC is itself valid-ish Ruby text with modifiers and
     * op-assigns, so wrapping it keeps it a legal seed.
     */
    static const char *pre[] = {
        /* 0: deeply-nestable short-circuit OR chain, literal left operands */
        "nil || true || false || 1 || (",
        /* 1: short-circuit AND chain with literal left operands */
        "true && 1 && nil && (",
        /* 2: op-assign ||= / &&= with literal-foldable rhs */
        "x = nil; x ||= 1 || (",
        /* 3: &&= chain */
        "y = 1; y &&= true && (",
        /* 4: modifier-form conditionals around the payload */
        "z = (1*1) && (",
        /* 5: nested ternary with literal conditions */
        "(nil ? 1 : (true ? 2 : (",
    };
    static const char *post[] = {
        ")",
        ")",
        ")",
        ")",
        ")",
        ")))",
    };
    size_t sel = mode % (sizeof(pre) / sizeof(pre[0]));

    size_t prelen = strlen(pre[sel]);
    size_t postlen = strlen(post[sel]);

    size_t total = prelen + plen + postlen;
    char *code = (char *)malloc(total + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, pre[sel], prelen);
    memcpy(code + prelen, payload, plen);
    memcpy(code + prelen + plen, post[sel], postlen);
    code[total] = '\0';

    /* mruby state, initialised fresh per input (project init is cheap). */
    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /*
     * NEW ROUTE: compile through a filename-carrying mrbc_context with no_exec
     * so codegen runs (reaching dispatch/dispatch_linked via the NODE_AND/
     * NODE_OR/NODE_OP_ASGN chains) without running the VM. This drives the
     * s->filename_index / debug_info branch inside codegen that the plain
     * mrb_load_string route does not shape the same way.
     */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "h2_shortcircuit.rb");
        c->no_exec = TRUE;
        /* compile-only: generate_code -> codegen -> dispatch on our chain */
        mrb_load_nstring_cxt(mrb, code, total, c);
        mrbc_context_free(mrb, c);
    }

    /*
     * Anchor: also drive the same bytes through the plain execute path, which
     * is the route the recorded PoC was shaped for. On the fixed build this
     * runs after the no_exec compile above; on the vulnerable build either
     * call may reproduce the chain-walk overflow.
     */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}