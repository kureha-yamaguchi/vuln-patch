#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H6 — gen_call safe-navigation route into dispatch().
 *
 * Root cause: dispatch() follows a 16-bit jump-link chain recorded by
 * genjmp2_0(OP_JMPNIL) in gen_call(safe=1) without validating that the
 * stored link still points at a real jump operand inside s->iseq. A
 * gen_move peephole on a literal/foldable receiver can leave the skip
 * link stale, so the walk reads out of bounds.
 *
 * Anchor: raw Ruby source passed to the loader the same way the reference
 * harness does (NUL-terminated copy of the fuzz bytes, no re-encoding).
 *
 * New route vs. accepted set:
 *   - uses mrbc_context + mrb_load_nstring_cxt with no_exec set first,
 *     so codegen runs (and dispatch walks the safe-nav chain) in the
 *     compile-only path before any VM execution;
 *   - calls mrb_load_file_cxt via an in-memory stream to drive the same
 *     bytes through a public entry point no accepted harness calls;
 *   - wraps the fuzzer-owned bytes in a safe-navigation scaffold that
 *     steers codegen into gen_call(safe=1)/gen_assignment.
 *
 * The fuzzer owns receivers/arguments: it mutates the payload spliced
 * between the literal receiver and the chained &. calls.
 */

static mrb_state *g_mrb;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) return 0;
    }

    /* Carve one control byte that selects the safe-nav scaffold variant,
       and hand libFuzzer the whole payload range. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /* Pick a literal/foldable receiver prefix so gen_move's peephole on a
       constant can leave the OP_JMPNIL skip link stale. */
    static const char *const recv[] = {
        "nil", "true", "false", "1*1", "(1 =~ 2)", "0", "(nil)"
    };
    const char *r = recv[sel % (sizeof(recv) / sizeof(recv[0]))];

    /* Scaffold shapes around the fuzzer-owned payload: chained safe-nav
       calls, safe-nav attribute assignment (gen_assignment path), and a
       modifier conditional to vary the surrounding peephole/jump state. */
    static const char *const pre[] = {
        "x = ",   "y = ",   "",       "z = ",   "w = "
    };
    static const char *const mid[] = {
        "&.foo(",  "&.bar(",  "&.baz = ", "&.m(", "&.n("
    };
    static const char *const post[] = {
        ")&.q(1)&.r = 2",
        ")&.s&.t = nil",
        " if 1",
        ")&.u(nil)&.v = 3 while false",
        ")&.w and nil"
    };
    const char *p0 = pre[(sel >> 3) % (sizeof(pre) / sizeof(pre[0]))];
    const char *p1 = mid[(sel >> 1) % (sizeof(mid) / sizeof(mid[0]))];
    const char *p2 = post[(sel >> 5) % (sizeof(post) / sizeof(post[0]))];

    size_t cap = strlen(r) + strlen(p0) + strlen(p1) + strlen(p2) + plen + 8;
    char *code = (char *)malloc(cap);
    if (!code) return 0;

    size_t off = 0;
    memcpy(code + off, p0, strlen(p0)); off += strlen(p0);
    memcpy(code + off, r, strlen(r));   off += strlen(r);
    memcpy(code + off, p1, strlen(p1)); off += strlen(p1);
    memcpy(code + off, payload, plen);  off += plen;
    memcpy(code + off, p2, strlen(p2)); off += strlen(p2);
    code[off] = '\0';

    /* Route A: compile-only path (no_exec) so codegen/dispatch runs on the
       safe-nav chain without the VM masking an earlier codegen fault. */
    mrbc_context *c = mrbc_context_new(g_mrb);
    if (c) {
        c->no_exec = TRUE;
        mrbc_filename(g_mrb, c, "h6_scall");
        mrb_load_nstring_cxt(g_mrb, code, off, c);
        g_mrb->exc = NULL;
        mrbc_context_free(g_mrb, c);
    }

    /* Route B: public file entry point (mrb_load_file_cxt) with an
       in-memory FILE*, driving the same bytes through a loader no
       accepted harness exercises. */
    FILE *f = fmemopen(code, off, "r");
    if (f) {
        mrbc_context *c2 = mrbc_context_new(g_mrb);
        if (c2) {
            c2->no_exec = TRUE;
            mrbc_filename(g_mrb, c2, "h6_scall_file");
            mrb_load_file_cxt(g_mrb, f, c2);
            g_mrb->exc = NULL;
            mrbc_context_free(g_mrb, c2);
        }
        fclose(f);
    }

    /* Route C: full parse+generate+run, the original anchored path. */
    mrb_load_nstring(g_mrb, code, off);
    g_mrb->exc = NULL;

    free(code);
    return 0;
}