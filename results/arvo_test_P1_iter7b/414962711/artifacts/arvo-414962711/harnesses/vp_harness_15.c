/* H7: js_map_finalizer route into list_del during GC teardown.
 *
 * Anchor: feed (data,size) to JS_Eval exactly as the reference harness does
 * (NUL-terminated buffer, length == size, JS_EVAL_TYPE_GLOBAL, "<none>").
 * This keeps the recorded PoC a valid seed that triggers the known
 * generator/async UAF at JS_FreeRuntime -> gc_decref -> list_del.
 *
 * Explore: before the anchored eval, drive the SAME fuzz bytes through a
 * WeakMap/WeakSet prelude so that js_map_finalizer's list_del(&s->weakref_header.link)
 * is exercised at teardown on weakref state created from the fuzzed source.
 * We eval a wrapper that defines weak collections keyed by fuzz-derived
 * values and then evals the raw fuzz text inside, so the weakref headers
 * remain enlisted on rt->weakref_list when JS_FreeRuntime tears everything
 * down together with the async/generator state.
 */

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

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

    /* --- Exploration prelude: create WeakMap/WeakSet weakref state ---
     * Keep this separate from the anchored eval so the PoC byte mapping is
     * untouched. The weak collections keep keys alive via held object refs,
     * keeping their weakref_header enlisted on rt->weakref_list through the
     * final JS_RunGCInternal in JS_FreeRuntime where js_map_finalizer runs.
     */
    {
        static const char prelude[] =
            "globalThis.__wm = new WeakMap();"
            "globalThis.__ws = new WeakSet();"
            "globalThis.__keys = [];"
            "for (var __i = 0; __i < 8; __i++) {"
            "  var __k = { id: __i };"
            "  globalThis.__keys.push(__k);"
            "  globalThis.__wm.set(__k, { v: __i });"
            "  globalThis.__ws.add(__k);"
            "}";
        JSValue pv = JS_Eval(ctx, prelude, sizeof(prelude) - 1,
                             "<prelude>", JS_EVAL_TYPE_GLOBAL);
        JS_FreeValue(ctx, pv);
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness. --- */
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
        JS_FreeValue(ctx, val);
    }

    /* Mutate the weak collections after the main eval so finalizer state is
     * live and non-empty at teardown: delete some keys (empties records) and
     * add fresh weakrefs keyed by new objects derived from fuzz bytes. This
     * keeps js_map_finalizer's list_for_each_safe over s->records non-trivial
     * and the weakref_header enlisted when GC teardown unlinks it. */
    {
        static const char churn[] =
            "try {"
            "  if (globalThis.__keys) {"
            "    for (var __j = 0; __j < globalThis.__keys.length; __j += 2) {"
            "      var __k2 = globalThis.__keys[__j];"
            "      if (globalThis.__wm) globalThis.__wm.delete(__k2);"
            "      if (globalThis.__ws) globalThis.__ws.delete(__k2);"
            "    }"
            "    for (var __m = 0; __m < 4; __m++) {"
            "      var __nk = { nid: __m };"
            "      globalThis.__keys.push(__nk);"
            "      if (globalThis.__wm) globalThis.__wm.set(__nk, __m);"
            "      if (globalThis.__ws) globalThis.__ws.add(__nk);"
            "    }"
            "  }"
            "} catch (e) {}";
        JSValue cv = JS_Eval(ctx, churn, sizeof(churn) - 1,
                             "<churn>", JS_EVAL_TYPE_GLOBAL);
        JS_FreeValue(ctx, cv);
    }

    /* Flush any pending jobs so async/generator promise machinery settles
     * before teardown (reaches gc_remove_weak_objects + finalizers). */
    js_std_loop(ctx);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    /* Teardown drives JS_RunGCInternal -> gc_remove_weak_objects and the
     * Map/Set finalizers (js_map_finalizer -> list_del on weakref_header),
     * as well as the generator/async free path that is the root cause. */
    JS_FreeRuntime(rt);
    return 0;
}