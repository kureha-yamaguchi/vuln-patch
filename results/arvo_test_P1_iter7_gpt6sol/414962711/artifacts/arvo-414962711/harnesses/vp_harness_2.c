#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static JSRuntime *h3_job_runtime;

static JSValue h3_gc_job(JSContext *ctx, int argc, JSValueConst *argv)
{
    static const char source[] = "void 0";
    (void)argc;
    (void)argv;

    /* The job still owns its argument while this collection runs. */
    JS_RunGC(h3_job_runtime);
    return JS_Eval(ctx, source, sizeof(source) - 1,
                   "<h3-job>", JS_EVAL_TYPE_GLOBAL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char scaffold_format[] =
        "(function(k){"
        "let box={tag:k};"
        "let waiting=new Promise(function(){});"
        "box.self=box;box.waiting=waiting;"
        "box.result=(async function(){"
        "let captured=box;await waiting;return captured;"
        "})();"
        "if(k&1){"
        "let it=(async function*(){"
        "let captured=box;await waiting;yield captured;"
        "})();box.it=it;box.next=it.next();"
        "}"
        "if(k&2)box.result.then(function(){return box;});"
        "if(k&4)box.other={parent:box};"
        "if(k&8)box.again=(async function(){"
        "let captured=box;await waiting;return captured;"
        "})();"
        "if(k&16)box.result.catch(function(){return box;});"
        "if(k&32)box.result.finally(function(){return box;});"
        "if(k&64)box.p2=waiting.then(function(){return box;});"
        "if(k&128)box.other2={parent:box,pending:waiting};"
        "return box;"
        "})(%u)";
    char scaffold[2048];
    uint8_t *null_terminated_data;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue cycle, val;
    JSContext *job_ctx = NULL;
    int n;

    if (size == 0 || size == (size_t)-1)
        return 0;

    null_terminated_data = malloc(size + 1);
    if (!null_terminated_data)
        return 0;
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    rt = JS_NewRuntime();
    if (!rt) {
        free(null_terminated_data);
        return 0;
    }
    ctx = JS_NewContext(rt);
    if (!ctx) {
        free(null_terminated_data);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);
    reset_nbinterrupts();

    /* All eight bits select references or releases around suspended state. */
    n = snprintf(scaffold, sizeof(scaffold), scaffold_format,
                 (unsigned)data[0]);
    if (n > 0 && (size_t)n < sizeof(scaffold)) {
        cycle = JS_Eval(ctx, scaffold, (size_t)n,
                        "<h3-cycle>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(cycle)) {
            h3_job_runtime = rt;
            if (JS_EnqueueJob(ctx, h3_gc_job, 1, &cycle) >= 0) {
                /* The queued job now holds the last external reference. */
                JS_FreeValue(ctx, cycle);
                JS_ExecutePendingJob(rt, &job_ctx);
            } else {
                JS_FreeValue(ctx, cycle);
            }
            h3_job_runtime = NULL;
            /* Collect again after the job has released its argument. */
            JS_RunGC(rt);
        }
    }

    /* Preserve the reference target's exact bytes-to-JS_Eval mapping. */
    val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                  "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    JS_RunGC(rt);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}