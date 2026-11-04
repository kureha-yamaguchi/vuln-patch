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

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       full (data,size) as a NUL-terminated string, length == size
       (final NUL not counted), filename "<none>". */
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

    /* ---- NEW ROUTE (driven BEFORE the anchored global eval) ----
       Compile the same PoC bytes as a MODULE but only compile it
       (JS_EVAL_FLAG_COMPILE_ONLY), leaving a JSModuleDef live in the
       runtime's gc_obj_list. This reaches the module marking/free paths
       (js_mark_module_def / JS_MarkContext) during the later GC passes,
       a route the generic global-eval harnesses do not take.
       JS_GetException is a project function no accepted harness calls. */
    {
        JSValue mod = JS_Eval(ctx, (const char *)null_terminated_data, size,
                              "<module>",
                              JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (JS_IsException(mod)) {
            JSValue exc = JS_GetException(ctx);
            JS_FreeValue(ctx, exc);
        } else {
            /* run the compiled module so its async/generator init paths
               (async_func_init) execute against the parsed state */
            JSValue res = JS_EvalFunction(ctx, mod);
            if (JS_IsException(res)) {
                JSValue exc = JS_GetException(ctx);
                JS_FreeValue(ctx, exc);
            } else {
                js_std_loop(ctx);
            }
            JS_FreeValue(ctx, res);
        }
    }

    /* Force a GC cycle while module/async objects are live: this reaches
       JS_RunGC -> JS_RunGCInternal -> gc_decref -> list_del on a live
       object graph, a different entry into the region than teardown. */
    JS_RunGC(rt);

    /* ---- ANCHOR: original crash route, PoC bytes mapped identically
       to the reference harness. ---- */
    reset_nbinterrupts();
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}