#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H7: js_map_finalizer / weakref teardown.
 *
 * Route goal: drive the fuzzed script inside a WeakMap/WeakSet dialect so the
 * weakref_list / s->records teardown path (js_map_finalizer -> list_del on
 * weakref_header.link) runs, and force that path to execute both during an
 * explicit mid-life GC (JS_RunGC) and again at runtime teardown.
 *
 * The recorded PoC bytes are still fed to JS_Eval verbatim (same byte->API
 * mapping as the reference harness) as the *global* program, so the generator/
 * async free that corrupts the gc_obj_list / weakref_list still happens. We
 * then additionally construct and drop WeakMap/WeakSet objects whose
 * finalizers walk the (possibly corrupted) lists, and we invoke GC explicitly
 * to reach the weak-object removal path (gc_remove_weak_objects -> map
 * weakref teardown) along a non-teardown route that no accepted harness takes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();

    /* ----- NEW ROUTE: seed a WeakMap/WeakSet dialect BEFORE the PoC eval -----
     * Build weak containers, populate them with freshly-allocated key objects,
     * then drop the strong references so the keys become eligible for weak
     * collection. The first byte of the fuzz input selects WeakMap vs WeakSet
     * and whether we keep a cyclic reference, giving the fuzzer control over
     * which weakref teardown branch (js_map_finalizer / map_delete_weakrefs)
     * fires. We deliberately do NOT clamp this selector.
     */
    {
        uint8_t sel = data[0];
        char pre[512];
        const char *ctor = (sel & 1) ? "WeakSet" : "WeakMap";
        int cyclic = (sel & 2) != 0;
        int nkeys = 1 + (sel % 7);  /* 1..7 */

        /* Create a weak container and a batch of keys, optionally forming a
         * cycle so the GC must walk children during teardown. */
        if (sel & 1) {
            snprintf(pre, sizeof(pre),
                "(function(){var w=new WeakSet();"
                "for(var k=0;k<%d;k++){var o={};w.add(o);%s}"
                "globalThis.__w=w;})();",
                nkeys,
                cyclic ? "o.self=o;o.w=w;" : "");
        } else {
            snprintf(pre, sizeof(pre),
                "(function(){var w=new WeakMap();"
                "for(var k=0;k<%d;k++){var o={};w.set(o,{v:k});%s}"
                "globalThis.__w=w;})();",
                nkeys,
                cyclic ? "o.self=o;" : "");
        }
        (void)ctor;
        JSValue pv = JS_Eval(ctx, pre, strlen(pre), "<weakdialect>",
                             JS_EVAL_TYPE_GLOBAL);
        JS_FreeValue(ctx, pv);
    }

    /* Force a GC now: this drives gc_remove_weak_objects and the weak map
     * teardown path (list_del on weakref_header.link) along the explicit
     * JS_RunGC route while the runtime is still live. */
    JS_RunGC(rt);

    /* ----- ANCHOR: feed the PoC bytes to JS_Eval exactly as the reference
     * harness does (NUL-terminated, length == size, GLOBAL mode). This is what
     * makes the recorded PoC a valid seed and reaches the generator/async free
     * that corrupts the GC lists. ----- */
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
    } else {
        /* consume the exception so it does not linger as a strong root that
         * would suppress weak collection */
        JSValue ex = JS_GetException(ctx);
        JS_FreeValue(ctx, ex);
    }

    /* After the PoC may have corrupted gc_obj_list / weakref_list, drop the
     * strong reference to the weak container and GC again, so the weak-map
     * finalizer walks the now-possibly-stale lists on the explicit GC route
     * (gc_remove_weak_objects -> js_map_finalizer / map_delete_weakrefs ->
     * list_del) rather than only at JS_FreeRuntime. */
    {
        const char *drop = "globalThis.__w = undefined;";
        JSValue dv = JS_Eval(ctx, drop, strlen(drop), "<drop>",
                             JS_EVAL_TYPE_GLOBAL);
        JS_FreeValue(ctx, dv);
    }
    JS_RunGC(rt);

    /* Teardown (final JS_RunGCInternal) — the original crash site also lives
     * here, but we have already exercised the weak-map teardown route twice
     * via explicit JS_RunGC above. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}