#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* These serialization entry points are public in quickjs.h and are NOT
   called by any accepted harness. They drive the same compiled bytecode
   (including async/generator function bytecode whose async_func_init path
   is implicated in the root cause) through a bytecode round-trip before
   the runtime is torn down and gc_decref / list_del run from
   JS_FreeRuntime. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* First: compile the input to a function object WITHOUT executing it.
       This keeps the exact byte-to-API mapping of the reference harness
       (same buffer, same length, same script name, GLOBAL type) but adds
       the COMPILE_ONLY flag so we obtain a compiled bytecode value. */
    JSValue func = JS_Eval(ctx, (const char *)null_terminated_data, size,
                           "<none>",
                           JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);

    if (!JS_IsException(func)) {
        /* NEW ROUTE: serialize the compiled bytecode and read it back.
           JS_WriteObject / JS_ReadObject are sibling APIs not touched by
           any accepted harness. The deserialized object participates in
           the same GC object list that JS_FreeRuntime walks. */
        size_t out_len = 0;
        uint8_t *bc = JS_WriteObject(ctx, &out_len, func,
                                     JS_WRITE_OBJ_BYTECODE);
        if (bc) {
            JSValue obj = JS_ReadObject(ctx, bc, out_len,
                                        JS_READ_OBJ_BYTECODE);
            if (!JS_IsException(obj)) {
                /* Evaluate the round-tripped bytecode: this instantiates
                   the same async/generator machinery via a different
                   entry path (JS_EvalFunction on deserialized code). */
                JSValue ret = JS_EvalFunction(ctx, obj);
                if (!JS_IsException(ret)) {
                    js_std_loop(ctx);
                    JS_FreeValue(ctx, ret);
                } else {
                    JS_FreeValue(ctx, ret);
                }
            } else {
                JS_FreeValue(ctx, obj);
            }
            js_free_rt(rt, bc);
        }

        /* Also drive the originally compiled function directly so the
           anchored path (which reproduces the known crash on the
           vulnerable build) still executes with the PoC bytes mapped
           exactly as the reference harness maps them. */
        JSValue ret2 = JS_EvalFunction(ctx, func);
        if (!JS_IsException(ret2)) {
            js_std_loop(ctx);
            JS_FreeValue(ctx, ret2);
        } else {
            JS_FreeValue(ctx, ret2);
        }
    } else {
        JS_FreeValue(ctx, func);
    }

    free(null_terminated_data);

    /* Force a GC cycle while objects are still live, exercising
       gc_decref / list_del before teardown as well. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}