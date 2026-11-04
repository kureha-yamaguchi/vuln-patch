#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    /* Keep the reference harness's exact byte-to-API mapping for the PoC:
       copy into a NUL-terminated buffer and pass (data, size) to JS_Eval. */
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

    /* NEW ROUTE 1: compile-only, then serialize via JS_WriteObject and
       deserialize via JS_ReadObject. These public entry points are not
       called by any accepted harness and build a fresh object graph that
       the GC must later walk (gc_decref / gc_scan / gc_free_cycles). This
       drives the same bytes through bytecode construction before we hit
       the anchored teardown path. */
    JSValue func = JS_Eval(ctx, (const char *)null_terminated_data, size,
                           "<module>",
                           JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(func)) {
        size_t bc_len = 0;
        uint8_t *bc = JS_WriteObject(ctx, &bc_len, func,
                                     JS_WRITE_OBJ_BYTECODE);
        if (bc) {
            /* Reconstruct the function from its serialized form: a distinct
               route that materializes GC objects (function bytecode, closure
               variables, etc.) which then live on gc_obj_list. */
            JSValue rebuilt = JS_ReadObject(ctx, bc, bc_len,
                                            JS_READ_OBJ_BYTECODE);
            if (!JS_IsException(rebuilt)) {
                /* Evaluate the deserialized bytecode. This can spin up
                   async/generator function states along a path that is
                   not the plain JS_Eval route. */
                JSValue r = JS_EvalFunction(ctx, rebuilt);
                if (!JS_IsException(r)) {
                    js_std_loop(ctx);
                    JS_FreeValue(ctx, r);
                } else {
                    /* JS_EvalFunction consumes rebuilt on success; on the
                       exception path it also consumes it, so nothing to
                       free here. */
                }
            } else {
                JS_FreeValue(ctx, rebuilt);
            }
            js_free_rt(rt, bc);
        }
        JS_FreeValue(ctx, func);
    } else {
        JS_FreeValue(ctx, func);
    }

    /* NEW ROUTE 2: also run the bytes as a normal global eval so pending
       generator/async states are created the way the PoC expects, then
       force an explicit incremental collection that walks the same lists
       the teardown GC walks. Running GC here (not just at teardown) exercises
       gc_decref/list_del while the context is still live. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    /* Force a mid-life GC pass: drives gc_decref -> list_del while objects
       and any freed async-function state are still reachable from the live
       runtime, a different ordering than the teardown-only path. */
    JS_RunGC(rt);

    /* Anchored teardown: reproduces the original route as a fallback, but
       only after the serialize/deserialize + mid-life-GC routes above have
       already executed and (on a fixed build) run to completion. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}