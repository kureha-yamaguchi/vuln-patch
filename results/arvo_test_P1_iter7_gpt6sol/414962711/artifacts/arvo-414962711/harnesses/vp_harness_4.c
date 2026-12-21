#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char job_script[] =
        "Promise.resolve().then(function () {"
        "  return (0, eval)(globalThis.__ossfuzz_h4_source);"
        "});";
    uint8_t *source;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue global, compiled, scheduled, val;
    unsigned int i;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    source = malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = 0;

    rt = JS_NewRuntime();
    if (!rt) {
        free(source);
        return 0;
    }
    ctx = JS_NewContext(rt);
    if (!ctx) {
        free(source);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /* Give the promise job the fuzzed source without changing the
       reference harness's direct JS_Eval input. */
    global = JS_GetGlobalObject(ctx);
    if (!JS_IsException(global)) {
        JSValue text = JS_NewStringLen(ctx, (const char *)source, size);
        if (!JS_IsException(text))
            JS_SetPropertyStr(ctx, global, "__ossfuzz_h4_source", text);
        JS_FreeValue(ctx, global);
    }

    reset_nbinterrupts();
    compiled = JS_Eval(ctx, job_script, sizeof(job_script) - 1,
                       "<promise-job>",
                       JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(compiled)) {
        scheduled = JS_EvalFunction(ctx, compiled);
        if (!JS_IsException(scheduled))
            JS_FreeValue(ctx, scheduled);
    }

    /* Preserve the recorded PoC's bytes-to-API mapping. */
    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size, "<none>",
                  JS_EVAL_TYPE_GLOBAL);
    free(source);

    /* The first job evaluates the fuzzed source inside a promise callback;
       that source can enqueue further async work. */
    for (i = 0; i < 1u + (unsigned int)data[0]; i++) {
        JSContext *job_ctx = NULL;
        int result = JS_ExecutePendingJob(rt, &job_ctx);
        if (result <= 0)
            break;
        if (size > 1 && (data[1] & 2))
            JS_RunGC(rt);
    }

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}