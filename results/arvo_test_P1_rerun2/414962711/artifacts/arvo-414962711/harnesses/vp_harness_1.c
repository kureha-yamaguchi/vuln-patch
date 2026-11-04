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

    /* Same bytes-to-API mapping as the reference harness: NUL-terminate,
       pass (ptr, size) to JS_Eval unchanged. This keeps the recorded PoC
       a valid seed. */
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

    /* First eval the input as a global script. This is how async/generator
       function objects get created (js_generator_function_call ->
       async_func_init), the exact allocation involved in the crash. */
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Drive the job queue: pending async/generator jobs run here, which
           may leave GC objects in an inconsistent linked state. */
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);

    /* EXPLORE 1: run the same source again as a MODULE. Async functions
       reached through a different compile/call path (top-level await,
       different async_func_init callers) exercise another route into the
       GC object list bookkeeping. */
    {
        JSValue mval = JS_Eval(ctx, (const char *)buf, size, "<mod>",
                               JS_EVAL_TYPE_MODULE);
        if (!JS_IsException(mval))
            js_std_loop(ctx);
        JS_FreeValue(ctx, mval);
    }

    free(buf);

    /* EXPLORE 2: force explicit GC passes while the runtime is still alive.
       JS_RunGC drives gc_decref -> gc_scan -> gc_free_cycles over the same
       gc_obj_list that JS_FreeRuntime later walks. If an async/generator
       state left a header linked after its backing memory was freed, the
       list_del write-after-free can surface here, along a path distinct
       from teardown. Running it twice exposes re-entrant list state. */
    JS_RunGC(rt);
    JS_RunGC(rt);

    /* Standard teardown: this is the original crash path
       (JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del). */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}