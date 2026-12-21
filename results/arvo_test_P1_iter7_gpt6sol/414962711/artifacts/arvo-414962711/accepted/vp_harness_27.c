#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char job_scaffold[] =
        "Promise.resolve().then(function () {"
        "  var v = globalThis.__oss_fuzz_job_value__;"
        "  return typeof v === 'function' ? v() : v;"
        "}).then(function (v) { return v; });";

    if (size == 0 || size == SIZE_MAX)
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

    /* Queue a Promise job that will consume the value produced by the
       unmodified fuzz input after that input has been evaluated. */
    JSValue scaffold = JS_Eval(ctx, job_scaffold,
                               sizeof(job_scaffold) - 1,
                               "<job-scaffold>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(scaffold)) {
        JSValue exception = JS_GetException(ctx);
        JS_FreeValue(ctx, exception);
    } else {
        JS_FreeValue(ctx, scaffold);
    }

    /* Preserve the reference target's bytes-to-JS_Eval mapping. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (JS_IsException(val)) {
        JSValue exception = JS_GetException(ctx);
        JS_FreeValue(ctx, exception);
        val = JS_NewStringLen(ctx, (const char *)data, size);
    }

    JSValue global = JS_GetGlobalObject(ctx);
    if (!JS_IsException(global)) {
        /* JS_SetPropertyStr consumes val; the queued job reads it later. */
        if (JS_SetPropertyStr(ctx, global, "__oss_fuzz_job_value__", val) < 0) {
            JSValue exception = JS_GetException(ctx);
            JS_FreeValue(ctx, exception);
        }
        JS_FreeValue(ctx, global);
    } else {
        JS_FreeValue(ctx, val);
        JSValue exception = JS_GetException(ctx);
        JS_FreeValue(ctx, exception);
    }

    /* The second input byte controls the full 1..256 job budget. The third
       controls whether collection occurs between queued jobs. */
    size_t job_budget = size > 1 ? (size_t)data[1] + 1 : 256;
    for (size_t i = 0; i < job_budget && JS_IsJobPending(rt); i++) {
        JSContext *job_ctx = NULL;
        int result = JS_ExecutePendingJob(rt, &job_ctx);
        if (result < 0 && job_ctx) {
            JSValue exception = JS_GetException(job_ctx);
            JS_FreeValue(job_ctx, exception);
        }
        if (result == 0)
            break;
        if (size > 2 && (data[2] & 1) && JS_IsJobPending(rt))
            JS_RunGC(rt);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}