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
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* ANCHOR: keep the reference harness's exact byte-to-API mapping so the
       recorded PoC is still a valid seed and still reaches the GC teardown
       path through JS_FreeContext / JS_FreeRuntime. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* EXPLORE (H8): drive the SAME bytes through the ES module eval path so
       JSModuleDef objects are created and later torn down via
       JS_FreeContext -> js_free_modules -> js_free_module_def (which ends in
       list_del(&m->link)). This opens a new route into the touched region:
       module compilation + module teardown, which the reference harness never
       exercises. We compile-only (JS_EVAL_FLAG_COMPILE_ONLY) to build the
       JSModuleDef without requiring a module loader for imports. */
    {
        JSValue mod = JS_Eval(ctx, (const char *)null_terminated_data, size,
                              "<module>",
                              JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (!JS_IsException(mod)) {
            /* Evaluate the compiled module function; this links/instantiates
               and leaves module defs enlisted on the runtime for teardown. */
            JSValue r = JS_EvalFunction(ctx, mod);
            if (!JS_IsException(r)) {
                js_std_loop(ctx);
            }
            JS_FreeValue(ctx, r);
        } else {
            JS_FreeValue(ctx, mod);
        }
    }

    free(null_terminated_data);

    js_std_free_handlers(rt);
    /* JS_FreeContext drives js_free_modules -> js_free_module_def -> list_del,
       then JS_FreeRuntime runs the GC teardown reaching gc_decref/list_del. */
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}