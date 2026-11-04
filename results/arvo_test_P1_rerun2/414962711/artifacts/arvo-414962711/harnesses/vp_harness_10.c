#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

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

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
       copy, length not counting the terminator. */
    uint8_t *buf = malloc(size + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    reset_nbinterrupts();

    /* NEW ROUTE: compile the same source as a MODULE (compile-only), then
       evaluate the resulting function value with JS_EvalFunction. Module
       compilation + deferred evaluation drives async/generator function
       construction (the async_func_init path whose freed stack underlies
       the GC list_del UAF) through a different entry sequence than the
       plain JS_Eval(GLOBAL) route the accepted harnesses take. */
    JSValue func = JS_Eval(ctx, (const char *)buf, size, "<module>",
                           JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);

    if (JS_IsException(func)) {
        /* Clear any pending exception so it does not linger as a root. */
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        JS_FreeValue(ctx, func);
    } else {
        /* Force a GC pass while the compiled-but-not-run module is live:
           this exercises gc_decref/gc_scan over freshly created closures
           and function bytecode before evaluation. */
        JS_RunGC(rt);

        JSValue res = JS_EvalFunction(ctx, func);
        if (JS_IsException(res)) {
            JSValue exc = JS_GetException(ctx);
            JS_FreeValue(ctx, exc);
        } else {
            /* Pump the job queue explicitly through the public API
               (JS_ExecutePendingJob) rather than only js_std_loop. This
               runs queued async/generator continuations and promise jobs,
               which construct and tear down JSAsyncFunctionState objects
               that sit on rt->gc_obj_list. */
            JSContext *job_ctx;
            int n;
            int guard = 0;
            for (;;) {
                n = JS_ExecutePendingJob(rt, &job_ctx);
                if (n <= 0)
                    break;
                if (++guard > 100000)
                    break;
                /* Interleave GC to churn the gc_obj_list while jobs are
                   still being created/freed. */
                if ((guard & 0x3f) == 0)
                    JS_RunGC(rt);
            }
        }
        JS_FreeValue(ctx, res);

        /* And still let the std loop drain anything timer/port based. */
        js_std_loop(ctx);
    }

    free(buf);

    /* Final explicit GC before teardown: reaching gc_decref/list_del here,
       on a runtime driven through the module+job route, is the sibling
       entry path into the crash region. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}