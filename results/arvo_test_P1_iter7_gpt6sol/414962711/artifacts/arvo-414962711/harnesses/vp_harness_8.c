#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2 || size == SIZE_MAX)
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

    uint8_t *source = malloc(size + 1);
    if (!source) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(source, data, size);
    source[size] = 0;

    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, "__frBytes",
                      JS_NewArrayBufferCopy(ctx, data, size));
    JS_SetPropertyStr(ctx, global, "__frText",
                      JS_NewStringLen(ctx, (const char *)data, size));
    JS_SetPropertyStr(ctx, global, "__frMode", JS_NewUint32(ctx, data[0]));
    JS_SetPropertyStr(ctx, global, "__frEntries", JS_NewUint32(ctx, data[1]));

    static const char setup[] =
        "(() => {"
        "  const bytes = globalThis.__frBytes;"
        "  const target = {};"
        "  const token = {};"
        "  const held = { bytes, text: globalThis.__frText };"
        "  if (globalThis.__frMode & 64)"
        "    held.view = new Uint8Array(bytes);"
        "  if (globalThis.__frMode & 128)"
        "    held.child = { parent: held };"
        "  const registry = new FinalizationRegistry(value => {"
        "    globalThis.__frLastCleanup = value;"
        "  });"
        "  registry.register(target, held, token);"
        "  if (globalThis.__frEntries & 1)"
        "    registry.register(target, new Uint8Array(bytes), token);"
        "  if (globalThis.__frEntries & 2)"
        "    registry.register(target, { text: held.text }, token);"
        "  globalThis.__frRegistry = registry;"
        "  globalThis.__frToken = token;"
        "  globalThis.__frTarget = target;"
        "  globalThis.__frHeld = held;"
        "})()";

    JSValue registry = JS_UNDEFINED;
    JSValue token = JS_UNDEFINED;
    JSValue unregister_fn = JS_UNDEFINED;
    JSValue setup_result =
        JS_Eval(ctx, setup, sizeof(setup) - 1, "<registry>",
                JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(setup_result)) {
        registry = JS_GetPropertyStr(ctx, global, "__frRegistry");
        token = JS_GetPropertyStr(ctx, global, "__frToken");
        if (!JS_IsException(registry))
            unregister_fn = JS_GetPropertyStr(ctx, registry, "unregister");
    }
    JS_FreeValue(ctx, setup_result);

    reset_nbinterrupts();
    JSValue result =
        JS_Eval(ctx, (const char *)source, size, "<none>",
                JS_EVAL_TYPE_GLOBAL);
    free(source);
    if (!JS_IsException(result)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, result);
    }

    /* Release the scaffold's strong references before unregistering. The
       evaluated input may also have retained or changed those references. */
    static const char release[] =
        "globalThis.__frHeld = undefined;"
        "globalThis.__frBytes = undefined;"
        "globalThis.__frText = undefined;";
    JSValue release_result =
        JS_Eval(ctx, release, sizeof(release) - 1, "<release>",
                JS_EVAL_TYPE_GLOBAL);
    JS_FreeValue(ctx, release_result);

    if (!JS_IsException(registry) && !JS_IsException(token) &&
        !JS_IsException(unregister_fn) &&
        !JS_IsUndefined(unregister_fn)) {
        JSValue unregistered =
            JS_Call(ctx, unregister_fn, registry, 1, &token);
        JS_FreeValue(ctx, unregistered);
    }

    JS_FreeValue(ctx, unregister_fn);
    JS_FreeValue(ctx, token);
    JS_FreeValue(ctx, registry);
    JS_FreeValue(ctx, global);

    JS_RunGC(rt);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}