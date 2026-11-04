#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3: if/unless/ternary with literal (nil/true/false/integer) condition,
 * modifier form — drive codegen(NODE_IF) -> genjmp_if/jmpnot -> dispatch().
 *
 * New route into the region:
 *   - uses mrb_load_nstring (public entry point NOT called by any accepted
 *     harness: it skips the strlen round trip and passes an explicit length),
 *   - uses a mrbc_context with no_exec/dump_result flags carved from the fuzz
 *     bytes so codegen runs but we avoid executing possibly-corrupt irep,
 *   - splices the fuzz bytes into a conditional "container" that forces the
 *     library to take the NODE_IF / modifier-if / ternary / short-circuit
 *     branch before it ever reaches the recorded PoC site.
 *
 * The fuzzer owns the condition and branch bodies through the carved payload.
 */

static mrb_state *g_mrb;

/* Fixed literal condition fragments that make codegen fold/peephole the jump,
 * matching the controlling-field description for H3. The fuzzer picks which
 * via a carved selector byte, then owns the rest of the source. */
static const char *const COND_PREFIX[] = {
    "if nil; ",
    "if true; ",
    "if false; ",
    "unless 1*1; ",
    "if 0; ",
    "(nil ? ",
    "x = 1 if ",
    "y = 2 unless ",
};
#define NCOND (int)(sizeof(COND_PREFIX)/sizeof(COND_PREFIX[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    if (!g_mrb) {
        g_mrb = mrb_open();
        if (!g_mrb) return 0;
    }
    mrb_state *mrb = g_mrb;

    /* carve controlling fields explicitly, full range to the fuzzer */
    uint8_t sel = data[0];
    uint8_t flags = data[1];
    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    int cond = sel % NCOND;
    const char *prefix = COND_PREFIX[cond];
    size_t preflen = strlen(prefix);

    /* Build the conditional container around the fuzz payload. The container
     * forces a literal/foldable-condition branch; the payload becomes the
     * branch body / remaining source, which the fuzzer mutates freely. */
    /* worst-case suffix " : 0)\nend\n" plus NUL */
    const char *suffix;
    if (cond == 5) {
        /* ternary form: "(nil ? <payload> : 0)" */
        suffix = " : 0)\n";
    } else if (cond >= 6) {
        /* modifier form: "x = 1 if <payload>" — no trailing end */
        suffix = "\n";
    } else {
        /* statement if/unless form needs a closing end */
        suffix = "\nend\n";
    }
    size_t suflen = strlen(suffix);

    size_t total = preflen + plen + suflen;
    char *code = (char *)malloc(total + 1);
    if (!code) return 0;

    memcpy(code, prefix, preflen);
    memcpy(code + preflen, payload, plen);
    memcpy(code + preflen + plen, suffix, suflen);
    code[total] = '\0';

    /* Route via mrbc_context (not used by accepted harnesses) so we can run
     * codegen under a dump/no_exec configuration driven by the fuzz bytes. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "h3_cond");
        /* bit 0: compile only (no_exec) — reaches codegen/dispatch without
         *          running a possibly-corrupt irep in the VM. */
        /* bit 1: dump_result — exercises mrb_codedump_all over whatever
         *          jump offsets dispatch() wrote (depth-1 route). */
        c->no_exec = (flags & 1) ? TRUE : FALSE;
        c->dump_result = (flags & 2) ? TRUE : FALSE;
    }

    /* Public entry point NOT exercised by accepted harnesses: mrb_load_nstring
     * passes explicit length. We still feed the fuzz bytes as the source body
     * exactly (no re-encoding), keeping the PoC a valid seed. */
    mrb_value v;
    if (c) {
        v = mrb_load_nstring_cxt(mrb, code, total, c);
    } else {
        v = mrb_load_nstring(mrb, code, total);
    }
    (void)v;

    /* clear any raised exception / arena so reuse of g_mrb stays cheap */
    mrb->exc = NULL;
    mrb_gc_arena_restore(mrb, 0);

    if (c) {
        mrbc_context_free(mrb, c);
    }
    free(code);
    return 0;
}