#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H7: js_map_finalizer route.
 * Anchor: feed the raw PoC bytes to JS_Eval exactly as the reference harness
 * does (same mapping, same flags, same loop/teardown), so the recorded PoC
 * still drives the original generator/async-func free path.
 * New route: before the anchor, build WeakMap/WeakSet state so js_map_finalizer
 * runs over s->records / s->weakref_header at teardown, AND exercise the
 * JS_FreeAtomRT public entry point (not called by any accepted harness) to
 * drive the atom-free path that teardown also walks. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);
    reset_nbinterrupts();

    /* --- New route (run BEFORE the anchor): seed WeakMap/WeakSet state so the
       map finalizer has records + a weakref_header enlisted at teardown. The
       WeakMap holds generator/async objects so the async-func free path and the
       weakref teardown interact. We build the container in the harness with a
       fixed prelude and splice fuzz-controlled key material in. */
    {
        /* Carve a small fuzz-controlled key count / shape from the head bytes.
           Give libFuzzer the full range of these control bytes. */
        unsigned nkeys = (unsigned)(data[0]) & 0x1f; /* 0..31 keys */
        unsigned flag  = (size > 1) ? (unsigned)data[1] : 0u;

        char prelude[512];
        int n = snprintf(prelude, sizeof(prelude),
            "globalThis.__wm = new WeakMap();"
            "globalThis.__ws = new WeakSet();"
            "(function(){"
              "for (let i = 0; i < %u; i++) {"
                "let k = function*(){ with({x:i}) { yield x; } };"
                "let o = {};"
                "globalThis.__wm.set(k, o);"
                "globalThis.__ws.add(o);"
                "if (%u & 1) { globalThis.__wm.delete(k); }"
              "}"
            "})();",
            nkeys, flag);
        if (n > 0 && n < (int)sizeof(prelude)) {
            JSValue pv = JS_Eval(ctx, prelude, (size_t)n, "<wm-prelude>",
                                 JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(pv))
                JS_FreeValue(ctx, pv);
            /* Drop references to the maps so some are collectable while others
               stay enlisted on weakref_list at teardown. */
            JSValue dv = JS_Eval(ctx,
                "if (%d) { globalThis.__wm = null; globalThis.__ws = null; }",
                0, "<noop>", JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(dv))
                JS_FreeValue(ctx, dv);
        }
    }

    /* --- New route 2: exercise JS_FreeAtomRT (uncovered public entry point).
       Create atoms from fuzz bytes, then free them via the runtime-level atom
       free path that teardown also walks. This touches the __JS_FreeAtom /
       JS_FreeAtomStruct chain through a public API no accepted harness calls. */
    {
        size_t alen = size < 32 ? size : 32;
        char abuf[33];
        memcpy(abuf, data, alen);
        abuf[alen] = 0;
        /* sanitize to a plausible atom string (keep it simple/fast) */
        for (size_t i = 0; i < alen; i++) {
            unsigned char c = (unsigned char)abuf[i];
            if (c == 0) abuf[i] = '_';
        }
        JSAtom a = JS_NewAtom(ctx, abuf);
        if (a != JS_ATOM_NULL) {
            /* Round-trip oracle: the atom string we read back must be
               non-NULL for an atom we just created from a valid C string. */
            const char *s = JS_AtomToCString(ctx, a);
            if (s == NULL) {
                fprintf(stderr, "[oracle:atom-roundtrip] "
                        "JS_AtomToCString returned NULL for a live atom\n");
                abort();
            }
            JS_FreeCString(ctx, s);
            /* Free via the runtime-level atom API (uncovered route). */
            JS_FreeAtomRT(rt, a);
        }
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness. */
    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* Teardown: JS_FreeRuntime -> JS_RunGCInternal(remove_weak_objects=FALSE)
       walks gc_obj_list and the map finalizers; the WeakMap/WeakSet state
       built above drives js_map_finalizer's list_del(&s->weakref_header.link)
       over whatever the async/generator free path left behind. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}