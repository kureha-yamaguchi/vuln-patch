#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char cycle_source[] =
        "(function () {"
        "  function makeCycle() {"
        "    const box = {};"
        "    let resume;"
        "    const pending = new Promise(r => { resume = r; });"
        "    async function suspended() { await pending; return box; }"
        "    box.self = box;"
        "    box.pending = pending;"
        "    box.resume = resume;"
        "    box.run = suspended;"
        "    box.promise = suspended();"
        "    return box;"
        "  }"
        "  globalThis.__gc_cycle = makeCycle();"
        "  return makeCycle();"
        "})()";
    static const char vary_source[] =
        "(function () {"
        "  const c = globalThis.__gc_cycle;"
        "  if (c && (c.mode & 1)) c.promise.then(() => c);"
        "  if (c && (c.mode & 2)) c.run();"
        "  if (c && (c.mode & 4)) c.resume(c);"
        "})()";

    if (size == 0 || size > (1u << 20))
        return 0;

    uint32_t mode = 0;
    for (size_t i = 0; i < size && i < 4; i++)
        mode |= (uint32_t)data[i] << (8 * i);

    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /*
     * One suspended async cycle is released immediately; the other remains
     * reachable so the input can alter its references before the next GC.
     */
    JSValue detached = JS_Eval(ctx, cycle_source, sizeof(cycle_source) - 1,
                               "<cycle>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(detached)) {
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue cycle = JS_GetPropertyStr(ctx, global, "__gc_cycle");

        JS_SetPropertyStr(ctx, detached, "payload",
                          JS_NewArrayBufferCopy(ctx, data, size));
        JS_SetPropertyStr(ctx, detached, "mode", JS_NewUint32(ctx, mode));

        if (!JS_IsException(cycle)) {
            JS_SetPropertyStr(ctx, cycle, "payload",
                              JS_NewArrayBufferCopy(ctx, data, size));
            JS_SetPropertyStr(ctx, cycle, "mode", JS_NewUint32(ctx, mode));
        }
        JS_FreeValue(ctx, cycle);
        JS_FreeValue(ctx, global);

        JS_FreeValueRT(rt, detached);
        JS_RunGC(rt);

        JSValue varied = JS_Eval(ctx, vary_source, sizeof(vary_source) - 1,
                                 "<cycle-control>", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(varied))
            JS_FreeValue(ctx, JS_GetException(ctx));
        else
            JS_FreeValue(ctx, varied);
    } else {
        JS_FreeValue(ctx, JS_GetException(ctx));
    }

    uint8_t *null_terminated_data = malloc(size + 1);
    if (null_terminated_data) {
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
    }

    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "__gc_cycle", JS_UNDEFINED);
    JS_FreeValue(ctx, global);
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}