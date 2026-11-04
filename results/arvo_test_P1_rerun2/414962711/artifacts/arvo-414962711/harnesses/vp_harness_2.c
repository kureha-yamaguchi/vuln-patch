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
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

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

    /* Route 1: evaluate as a MODULE. This drives the async/generator
       lowering and the top-level-await / dynamic-import paths, which
       allocate JSAsyncFunctionState objects through async_func_init and
       register them on gc_obj_list. The accepted harnesses only ever
       use JS_EVAL_TYPE_GLOBAL, so this is a new route into the same
       region (JS_FreeRuntime -> JS_RunGCInternal -> gc_decref). */
    JSValue mval = JS_Eval(ctx, (const char *)buf, size, "<module>",
                           JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_ASYNC);
    if (!JS_IsException(mval)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, mval);
    } else {
        /* swallow pending exception so it doesn't linger as a GC root */
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    }

    /* Also drive the same bytes through a global eval so generator /
       async function objects created there join the object graph too. */
    JSValue gval = JS_Eval(ctx, (const char *)buf, size, "<global>",
                           JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(gval)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, gval);
    } else {
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
    }

    free(buf);

    /* Route 2 (uncovered route-in): force a full cyclic GC pass BEFORE
       teardown. JS_RunGC -> JS_RunGCInternal -> gc_decref -> list_del
       is the exact crash call-graph, but reached here through the public
       JS_RunGC entry point rather than only through JS_FreeRuntime. A
       stale / half-freed async_func object left on gc_obj_list will be
       walked by list_del at this point instead of (or in addition to)
       the final free, giving a distinct innermost reach into the same
       region. Run it a couple of times to exercise re-entrant GC state. */
    JS_RunGC(rt);
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}