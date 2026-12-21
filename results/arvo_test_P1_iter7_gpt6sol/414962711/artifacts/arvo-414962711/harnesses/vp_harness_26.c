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
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    /*
     * Build a suspended async activation that captures an object cycle.
     * Keep the complete fuzz input reachable through that cycle as well as
     * passing it, unchanged, to the anchored evaluation below.
     */
    JSValue global = JS_GetGlobalObject(ctx);
    JSValue box = JS_NewObject(ctx);
    if (!JS_IsException(global) && !JS_IsException(box)) {
        JS_SetPropertyStr(ctx, box, "payload",
                          JS_NewStringLen(ctx, (const char *)data, size));
        JS_SetPropertyStr(ctx, global, "__fuzz_async_cycle", box);
    } else {
        JS_FreeValue(ctx, box);
    }
    JS_FreeValue(ctx, global);

    static const char scaffold[] =
        "(function () {"
        "  const box = globalThis.__fuzz_async_cycle;"
        "  if (!box) return;"
        "  box.self = box;"
        "  const gate = new Promise(function () {});"
        "  box.suspended = (async function () {"
        "    const captured = box;"
        "    await gate;"
        "    return captured;"
        "  })();"
        "})();";
    JSValue setup = JS_Eval(ctx, scaffold, sizeof(scaffold) - 1,
                            "<async-cycle>", JS_EVAL_TYPE_GLOBAL);
    JS_FreeValue(ctx, setup);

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
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    static const char release[] = "globalThis.__fuzz_async_cycle = undefined;";
    JSValue released = JS_Eval(ctx, release, sizeof(release) - 1,
                               "<release-cycle>", JS_EVAL_TYPE_GLOBAL);
    JS_FreeValue(ctx, released);
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}