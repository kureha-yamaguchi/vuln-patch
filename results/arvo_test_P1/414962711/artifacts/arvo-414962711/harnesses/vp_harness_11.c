/* Sibling-bug harness for quickjs GC heap-use-after-free in JS_FreeRuntime/gc_decref.
 * Keeps the reference harness byte->API mapping (JS_Eval, JS_EVAL_TYPE_GLOBAL)
 * so the recorded PoC still triggers, then opens a new route: it drives the
 * same bytes through JS_RunGC (route-in that reaches JS_RunGCInternal/gc_decref
 * outside of teardown) and through a module-compile path, exercising extra GC
 * passes over gc_obj_list before the final JS_FreeRuntime teardown. */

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

    /* ANCHOR: identical byte-to-API mapping as the reference harness.
       The recorded PoC crashes here (or during teardown) on the vulnerable build. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* NEW ROUTE 1: force an explicit GC cycle over gc_obj_list while the
           runtime is still live. This reaches JS_RunGC -> JS_RunGCInternal ->
           gc_decref -> list_del along a path distinct from JS_FreeRuntime
           teardown. A dangling GC object left by a mishandled async/generator
           state would be hit here first. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    } else {
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    }

    /* NEW ROUTE 2: re-drive the same bytes through the module compile path.
       This produces a function-bytecode / module GC object graph that is
       shaped differently from the global-eval graph, exercising
       js_mark_module_def and free_function_bytecode during the next GC. */
    reset_nbinterrupts();
    JSValue mod = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<mod>",
                          JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(mod)) {
        /* Evaluate the compiled module value, then GC again so the resulting
           object graph is walked by gc_decref before teardown. */
        JSValue ev = JS_EvalFunction(ctx, mod);
        if (!JS_IsException(ev)) {
            js_std_loop(ctx);
            JS_FreeValue(ctx, ev);
        } else {
            JSValue exc = JS_GetException(ctx);
            JS_FreeValue(ctx, exc);
        }
        /* mod ownership consumed by JS_EvalFunction */
        JS_RunGC(rt);
    } else {
        JS_FreeValue(ctx, mod);
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    }

    free(null_terminated_data);

    /* Final teardown: still runs JS_FreeRuntime -> gc_decref -> list_del,
       preserving the original crash route for the anchored PoC. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}