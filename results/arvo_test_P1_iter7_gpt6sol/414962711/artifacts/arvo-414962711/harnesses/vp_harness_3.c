#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char pending_job_source[] =
        "Promise.resolve().then(function () { return 0; });";
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    JSContext *job_ctx;
    uint8_t *source;
    unsigned job_budget, gc_period, executed;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    source = malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = 0;

    /* These bytes control scheduling, but remain part of the source passed
       unchanged to JS_Eval. */
    job_budget = 1u + (unsigned)data[0];
    gc_period = size > 1 ? (unsigned)data[1] : 0;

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

    /* Guarantee a pending job even when the fuzzed source fails to parse. */
    reset_nbinterrupts();
    val = JS_Eval(ctx, pending_job_source, sizeof(pending_job_source) - 1,
                  "<pending-job>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val))
        JS_FreeValueRT(rt, val);

    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size, "<none>",
                  JS_EVAL_TYPE_GLOBAL);
    free(source);

    /* Release the source's result while its async work may still be queued. */
    if (!JS_IsException(val))
        JS_FreeValueRT(rt, val);

    for (executed = 0; executed < job_budget; executed++) {
        if (JS_ExecutePendingJob(rt, &job_ctx) == 0)
            break;
        if (gc_period != 0 && (executed + 1) % gc_period == 0)
            JS_RunGC(rt);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}