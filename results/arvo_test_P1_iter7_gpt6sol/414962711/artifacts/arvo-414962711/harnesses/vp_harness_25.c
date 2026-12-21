#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char cycle_source[] =
        "globalThis.__fuzz_async_cycle = (() => {"
        "  const box = {};"
        "  box.self = box;"
        "  box.pending = (async function () {"
        "    await new Promise(resolve => { box.wake = resolve; });"
        "    return box;"
        "  })();"
        "  return box;"
        "})();";

    if (size == 0 || size == SIZE_MAX)
        return 0;

    uint8_t *source = malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = 0;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt) {
        free(source);
        return 0;
    }
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        free(source);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /* Compile and execute a separate entry path that leaves an async
       continuation reachable through an object-and-promise cycle. */
    JSValue compiled = JS_Eval(ctx, cycle_source, sizeof(cycle_source) - 1,
                               "<async-cycle>",
                               JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(compiled)) {
        JSValue result = JS_EvalFunction(ctx, compiled);
        JS_FreeValue(ctx, result);
    } else {
        JS_FreeValue(ctx, compiled);
    }

    JSValue global = JS_GetGlobalObject(ctx);
    JSValue box = JS_GetPropertyStr(ctx, global, "__fuzz_async_cycle");
    if (!JS_IsException(box) && !JS_IsUndefined(box)) {
        JS_SetPropertyStr(ctx, box, "input",
                          JS_NewStringLen(ctx, (const char *)data, size));
        if (data[0] & 1)
            JS_SetPropertyStr(ctx, box, "feedback", JS_DupValue(ctx, box));
    }
    JS_FreeValue(ctx, box);
    JS_FreeValue(ctx, global);

    /* Preserve the reference target's exact source-bytes-to-evaluation
       mapping for the recorded seed. */
    reset_nbinterrupts();
    JSValue val = JS_Eval(ctx, (const char *)source, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);
    free(source);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* Remove the external root so cycle collection, rather than ordinary
       refcount-zero cleanup, must release the suspended async state. */
    global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "__fuzz_async_cycle", JS_UNDEFINED);
    JS_FreeValue(ctx, global);
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}