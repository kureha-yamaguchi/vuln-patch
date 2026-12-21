#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void clear_exception(JSContext *ctx)
{
    JSValue exception = JS_GetException(ctx);
    JS_FreeValue(ctx, exception);
}

static void queue_result_reaction(JSContext *ctx, JSValueConst value)
{
    JSValue global = JS_GetGlobalObject(ctx);
    if (JS_IsException(global)) {
        clear_exception(ctx);
        return;
    }

    JSValue promise_ctor = JS_GetPropertyStr(ctx, global, "Promise");
    if (JS_IsException(promise_ctor)) {
        clear_exception(ctx);
        goto done_global;
    }

    JSValue resolve = JS_GetPropertyStr(ctx, promise_ctor, "resolve");
    if (JS_IsException(resolve)) {
        clear_exception(ctx);
        goto done_ctor;
    }

    /* The evaluated source controls the value passed into Promise
       resolution, including any thenable behavior it provides. */
    JSValue promise = JS_Call(ctx, resolve, promise_ctor, 1, &value);
    if (JS_IsException(promise)) {
        clear_exception(ctx);
        goto done_resolve;
    }

    JSValue then = JS_GetPropertyStr(ctx, promise, "then");
    if (JS_IsException(then)) {
        clear_exception(ctx);
        goto done_promise;
    }

    JSValue reaction = JS_Call(ctx, then, promise, 0, NULL);
    if (JS_IsException(reaction))
        clear_exception(ctx);
    else
        JS_FreeValue(ctx, reaction);

    JS_FreeValue(ctx, then);
done_promise:
    JS_FreeValue(ctx, promise);
done_resolve:
    JS_FreeValue(ctx, resolve);
done_ctor:
    JS_FreeValue(ctx, promise_ctor);
done_global:
    JS_FreeValue(ctx, global);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size == SIZE_MAX)
        return 0;

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data)
        return 0;
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt) {
        free(null_terminated_data);
        return 0;
    }
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        free(null_terminated_data);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /* Exercise the alternate evaluation entry point and a real queued
       Promise reaction before the anchored evaluation. */
    static const char scaffold[] = "Promise.resolve().then(() => 0)";
    JSValue global = JS_GetGlobalObject(ctx);
    if (!JS_IsException(global)) {
        JSValue setup = JS_EvalThis(ctx, global, scaffold,
                                    sizeof(scaffold) - 1,
                                    "<promise-job>", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(setup))
            clear_exception(ctx);
        else
            JS_FreeValue(ctx, setup);
        JS_FreeValue(ctx, global);

        JSContext *job_ctx = NULL;
        if (JS_ExecutePendingJob(rt, &job_ctx) < 0)
            clear_exception(job_ctx ? job_ctx : ctx);
    } else {
        clear_exception(ctx);
    }

    /* Preserve the reference target's exact PoC-to-JS_Eval mapping. */
    reset_nbinterrupts();
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        queue_result_reaction(ctx, val);

        for (int jobs = 0; jobs < 32; jobs++) {
            JSContext *job_ctx = NULL;
            int result = JS_ExecutePendingJob(rt, &job_ctx);
            if (result <= 0) {
                if (result < 0)
                    clear_exception(job_ctx ? job_ctx : ctx);
                break;
            }
            if ((data[0] & 2) && (jobs & 1))
                JS_RunGC(rt);
        }

        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}