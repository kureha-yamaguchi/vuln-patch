#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H1 variant: reach gc_decref via an explicit mid-flight JS_RunGC on the
 * same bytes, through the compile-only + JS_EvalFunction route plus an
 * extra GC pass that the reference harness never performs. This drives the
 * generator/async teardown object through JS_RunGCInternal(rt, TRUE) ->
 * gc_remove_weak_objects -> gc_decref while the context is still live,
 * which is a distinct call path from the teardown-only route.
 *
 * Metamorphic oracle: compiling the same source twice (compile-only) in the
 * same runtime must agree on exception-ness; any correct implementation is
 * deterministic for a pure parse/compile with no side effects having run.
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

    /* Route A: compile-only, so we obtain a function object (generator/async
     * closures become live GC objects) without running it yet. */
    JSValue compiled = JS_Eval(ctx, (const char *)buf, size, "<none>",
                               JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    int compiled_exc = JS_IsException(compiled);

    /* Metamorphic: a second compile-only of the same bytes must agree on
     * whether it is an exception. (Pure compile is deterministic.) */
    reset_nbinterrupts();
    JSValue compiled2 = JS_Eval(ctx, (const char *)buf, size, "<none>",
                                JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    int compiled2_exc = JS_IsException(compiled2);

    if (compiled_exc != compiled2_exc) {
        fprintf(stderr, "[oracle:compile-determinism] same source compiled "
                        "differently: %d vs %d\n", compiled_exc, compiled2_exc);
        abort();
    }
    if (compiled2_exc) {
        JS_FreeValue(ctx, JS_GetException(ctx));
    } else {
        JS_FreeValue(ctx, compiled2);
    }

    /* Force a full GC NOW, while the compiled (but not yet executed)
     * generator/async function objects are live on gc_obj_list. This runs
     * JS_RunGCInternal(rt, TRUE) -> gc_remove_weak_objects -> gc_decref ->
     * list_del over objects that the teardown-only path never sees in this
     * half-constructed state. New route: JS_RunGC before any execution. */
    JS_RunGC(rt);

    if (!compiled_exc) {
        /* Route B: now execute the compiled function. This is the point at
         * which async_func_init / js_generator_function_call allocate and
         * (on error) free the async state. */
        JSValue val = JS_EvalFunction(ctx, compiled);

        /* Another GC right after execution, before js_std_loop drains jobs,
         * so a freed-but-enlisted async/generator header is walked by
         * gc_decref while the runtime is still live. */
        JS_RunGC(rt);

        if (!JS_IsException(val)) {
            js_std_loop(ctx);
            /* GC between job drain and free, exercising gc_decref again. */
            JS_RunGC(rt);
            JS_FreeValue(ctx, val);
        } else {
            JS_FreeValue(ctx, JS_GetException(ctx));
            JS_FreeValue(ctx, val);
        }
    } else {
        JS_FreeValue(ctx, JS_GetException(ctx));
        JS_FreeValue(ctx, compiled);
    }

    free(buf);

    /* Final teardown still reaches gc_decref via JS_FreeRuntime. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}