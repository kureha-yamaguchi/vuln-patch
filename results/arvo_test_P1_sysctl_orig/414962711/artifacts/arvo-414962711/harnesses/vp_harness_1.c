#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>

/*
 * Root-cause probe: the cycle collector (gc_decref -> list_del) walks
 * rt->gc_obj_list and assumes every linked header is still live.  The
 * original crash shows a header freed by async_func_init (generator
 * call failure path) but still linked when JS_FreeRuntime runs the GC.
 *
 * This harness keeps the reference bytes->API mapping (whole input as
 * NUL-terminated global script). It also reaches gc_decref through the
 * public JS_RunGC at several lifecycle points, not only via
 * JS_FreeRuntime:
 *   - right after evaluation (exception or not),
 *   - after the job loop drains pending promises/async work,
 *   - after releasing the eval result,
 *   - after freeing the context, before freeing the runtime.
 * Any stale entry left on gc_obj_list by a generator/async init path is
 * then touched by list_del from a different caller.
 */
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
    /* the final 0 does not count (as in strlen) */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    /* Route 1: explicit GC immediately after evaluation, while the
       evaluation result / pending exception is still held. */
    JS_RunGC(rt);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        /* Route 2: GC after the job loop has run async continuations. */
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
        /* Route 3: GC after dropping the last external reference to the
           result, so cycles reachable only from it are collected here. */
        JS_RunGC(rt);
    } else {
        /* Exception path: run the GC again with the exception pending. */
        JS_RunGC(rt);
    }

    js_std_free_handlers(rt);
    /* Route 4: GC after std handlers are freed but before the context is. */
    JS_RunGC(rt);
    JS_FreeContext(ctx);
    /* Route 5: GC with no live context, before runtime teardown. */
    JS_RunGC(rt);
    /* Route 6: original crash route, JS_FreeRuntime -> JS_RunGCInternal. */
    JS_FreeRuntime(rt);
    return 0;
}