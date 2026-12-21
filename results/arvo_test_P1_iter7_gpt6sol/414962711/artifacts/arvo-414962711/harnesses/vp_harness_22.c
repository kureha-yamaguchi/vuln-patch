#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void probe_async_lexical_closure(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    JSValue promise;
    char script[512];
    int script_len;
    unsigned int a = size > 0 ? data[0] : 0;
    unsigned int b = size > 1 ? data[1] : 0;
    unsigned int awaited = size > 2 ? data[2] : 0;
    unsigned int mode = size > 3 ? data[3] : 0;

    script_len = snprintf(
        script, sizeof(script),
        "(async function () {"
        "  let first = { value: %u };"
        "  let second = { value: %u };"
        "  const getFirst = () => first;"
        "  const getSecond = () => second;"
        "  const getBoth = () => [first, second];"
        "  await Promise.resolve(%u);"
        "  if (%u & 1) first = { getSecond, second };"
        "  if (%u & 2) second = { getFirst, first };"
        "  return getBoth;"
        "})()",
        a, b, awaited, mode, mode);
    if (script_len < 0 || (size_t)script_len >= sizeof(script))
        return;

    rt = JS_NewRuntime();
    if (!rt)
        return;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return;
    }
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();
    promise = JS_Eval(ctx, script, (size_t)script_len,
                      "<async-lexical-closure>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(promise)) {
        /* Release the caller's reference while the suspended frame and
           its captured lexical variables can still be held by a job. */
        JS_FreeValueRT(rt, promise);
        js_std_loop(ctx);
    } else {
        JS_FreeValueRT(rt, promise);
    }

    JS_RunGC(rt);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    uint8_t *null_terminated_data;
    JSValue val;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    /* Exercise lexical-reference closure before the independent, unchanged
       evaluation of the recorded input below. */
    probe_async_lexical_closure(data, size);

    rt = JS_NewRuntime();
    if (!rt)
        return 0;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                  "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}