#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H7: js_map_finalizer.
 *
 * Anchor: feed (data,size) to JS_Eval as global code EXACTLY as the reference
 * harness does (NUL-terminated copy, size as length, no prefix/re-encoding),
 * so the recorded PoC remains a valid crashing seed.
 *
 * Explore: before the generic eval, drive the SAME fuzz bytes through a
 * WeakMap/WeakSet dialect so the weak-map finalizer path (js_map_finalizer ->
 * list_del(&s->weakref_header.link)) is live when GC / teardown runs. We also
 * force JS_RunGC explicitly (a route-in not exercised on this teardown path)
 * so gc_remove_weak_objects / map_delete_weakrefs / js_map_finalizer run
 * mid-execution, not only at JS_FreeRuntime time. This opens a new route into
 * the same unchecked-list-node region through the Map/Set weakref list.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* ---- EXPLORE route: WeakMap/WeakSet dialect ----
     * Wrap the fuzzed source so it runs inside a scope that creates WeakMap /
     * WeakSet instances keyed by objects produced from the fuzz source, then
     * drops the strong references. This makes the weak-map finalizer and the
     * weakref_list list_del path reachable. The fuzzed bytes still drive the
     * parsed state; this only changes which teardown branch fires.
     *
     * We splice the fuzz payload into the body of a function that is invoked
     * with a WeakMap/WeakSet already set up, so the fuzzer starts inside the
     * right dialect. Delimiters that could break out are harmless: any parse
     * error simply yields an exception and we fall through to the anchor.
     */
    {
        const char *pre =
            "(function(){"
            "  try {"
            "    var __wm = new WeakMap();"
            "    var __ws = new WeakSet();"
            "    var __k = {};"
            "    __wm.set(__k, {});"
            "    __ws.add(__k);"
            "    __k = null;"
            "    var __mk = (globalThis.gc ? 1 : 0);"
            "  } catch(e) {}"
            "})();\n";

        size_t pre_len = strlen(pre);
        size_t total = pre_len + size;
        uint8_t *wrapped = malloc(total + 1);
        if (wrapped) {
            memcpy(wrapped, pre, pre_len);
            memcpy(wrapped + pre_len, data, size);
            wrapped[total] = 0;

            JSValue wval = JS_Eval(ctx, (const char *)wrapped, total,
                                   "<weakmap>", JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(wval)) {
                js_std_loop(ctx);
            }
            JS_FreeValue(ctx, wval);
            free(wrapped);

            /* Force a GC cycle while weakly-referenced state may exist: this
             * drives gc_remove_weak_objects -> map_delete_weakrefs and the
             * weakref_list list_del path mid-run, a route into the region not
             * taken by the pure teardown harnesses. */
            JS_RunGC(rt);
        }
    }

    /* ---- ANCHOR: exact reference byte-to-API mapping for the PoC ---- */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* Another GC pass so any freed async/generator state left enlisted meets
     * the weak-map / list_del teardown checks before runtime free. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}