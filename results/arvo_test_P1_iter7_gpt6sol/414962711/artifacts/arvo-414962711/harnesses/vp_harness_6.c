#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char scaffold[] =
        "(function () {"
        "  var b = globalThis.__fuzzAB;"
        "  var d = globalThis.__fuzzDetachedAB;"
        "  globalThis.__fuzzView = new Uint8Array(b);"
        "  globalThis.__fuzzSlice ="
        "      new Uint8Array(b, globalThis.__fuzzOff, globalThis.__fuzzLen);"
        "  globalThis.__fuzzDetachedView = new Uint8Array(d);"
        "  globalThis.__fuzzDataView = new DataView(d);"
        "  try {"
        "    globalThis.__fuzzWideView = new Uint8Array("
        "        b, globalThis.__fuzzWideOff, globalThis.__fuzzWideLen);"
        "  } catch (e) {}"
        "})()";
    JSRuntime *rt;
    JSContext *ctx;
    JSValue global, ab, detached_ab, setup, val;
    uint8_t *source;

    if (size < 10 || size > (1u << 20))
        return 0;

    rt = JS_NewRuntime();
    if (!rt)
        return 0;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    source = malloc(size + 1);
    if (!source) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(source, data, size);
    source[size] = 0;

    global = JS_GetGlobalObject(ctx);
    ab = JS_NewArrayBufferCopy(ctx, data, size);
    detached_ab = JS_NewArrayBufferCopy(ctx, data, size);
    if (!JS_IsException(global) &&
        !JS_IsException(ab) &&
        !JS_IsException(detached_ab)) {
        JS_SetPropertyStr(ctx, global, "__fuzzAB", JS_DupValue(ctx, ab));
        JS_SetPropertyStr(ctx, global, "__fuzzDetachedAB",
                          JS_DupValue(ctx, detached_ab));
        JS_SetPropertyStr(ctx, global, "__fuzzOff",
                          JS_NewUint32(ctx, data[0]));
        JS_SetPropertyStr(ctx, global, "__fuzzLen",
                          JS_NewUint32(ctx, data[1]));
        JS_SetPropertyStr(ctx, global, "__fuzzWideOff",
                          JS_NewUint32(ctx, read_u32(data + 2)));
        JS_SetPropertyStr(ctx, global, "__fuzzWideLen",
                          JS_NewUint32(ctx, read_u32(data + 6)));

        reset_nbinterrupts();
        setup = JS_Eval(ctx, scaffold, sizeof(scaffold) - 1,
                        "<typed-array-scaffold>", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(setup))
            JS_FreeValue(ctx, JS_GetException(ctx));
        JS_FreeValue(ctx, setup);

        /* Exercise finalization both after detachment and while a second
           ArrayBuffer still has attached typed-array views. */
        JS_DetachArrayBuffer(ctx, detached_ab);
        JS_SetPropertyStr(ctx, global, "__fuzzDetachedView", JS_UNDEFINED);
        JS_SetPropertyStr(ctx, global, "__fuzzDataView", JS_UNDEFINED);
        JS_RunGC(rt);
    }

    /* Preserve the reference target's exact bytes-to-JS_Eval mapping. */
    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size, "<none>",
                  JS_EVAL_TYPE_GLOBAL);
    free(source);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    if (!JS_IsException(global)) {
        JS_SetPropertyStr(ctx, global, "__fuzzView", JS_UNDEFINED);
        JS_SetPropertyStr(ctx, global, "__fuzzSlice", JS_UNDEFINED);
        JS_SetPropertyStr(ctx, global, "__fuzzWideView", JS_UNDEFINED);
        JS_SetPropertyStr(ctx, global, "__fuzzAB", JS_UNDEFINED);
        JS_SetPropertyStr(ctx, global, "__fuzzDetachedAB", JS_UNDEFINED);
    }
    JS_FreeValue(ctx, ab);
    JS_FreeValue(ctx, detached_ab);
    JS_FreeValue(ctx, global);
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}