#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char finrec_script[] =
    "(function () {"
    "  let payload = globalThis.__fuzz_finrec_payload;"
    "  const mode = globalThis.__fuzz_finrec_mode;"
    "  const flag = globalThis.__fuzz_finrec_flag;"
    "  const registry = new FinalizationRegistry(function (held) {"
    "    if (held.flag && (held.mode & 1)) held.payload.byteLength;"
    "  });"
    "  const token = {};"
    "  for (let i = 0; i < 3; i++) {"
    "    const target = {};"
    "    const held = { payload: payload, mode: mode, flag: flag,"
    "      generator: (async function* () { yield payload; })() };"
    "    registry.register(target, held, token);"
    "  }"
    "  payload = null;"
    "  delete globalThis.__fuzz_finrec_payload;"
    "  return registry.unregister(token);"
    "})()";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    uint8_t *source = malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = 0;

    uint32_t mode = 0;
    for (size_t i = 0; i < 4 && i < size; i++)
        mode |= (uint32_t)data[i] << (8 * i);

    /* Exercise unregister with byte-controlled held values before replaying
       the source. Keep this runtime separate from the exact PoC replay. */
    JSRuntime *rt = JS_NewRuntime();
    if (rt) {
        JSContext *ctx = JS_NewContext(rt);
        if (ctx) {
            test_one_input_init(rt, ctx);

            JSValue global = JS_GetGlobalObject(ctx);
            JS_SetPropertyStr(ctx, global, "__fuzz_finrec_payload",
                              JS_NewArrayBufferCopy(ctx, data, size));
            JS_SetPropertyStr(ctx, global, "__fuzz_finrec_mode",
                              JS_NewUint32(ctx, mode));
            JS_SetPropertyStr(ctx, global, "__fuzz_finrec_flag",
                              JS_NewBool(ctx, data[0]));
            JS_FreeValue(ctx, global);

            JSValue result = JS_Eval(ctx, finrec_script,
                                     sizeof(finrec_script) - 1,
                                     "<finrec>", JS_EVAL_TYPE_GLOBAL);
            if (JS_IsException(result)) {
                JSValue exception = JS_GetException(ctx);
                JS_FreeValue(ctx, exception);
            } else {
                JS_FreeValue(ctx, result);
            }
            JS_RunGC(rt);

            reset_nbinterrupts();
            JSValue val = JS_Eval(ctx, (const char *)source, size,
                                  "<none>", JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(val)) {
                js_std_loop(ctx);
                JS_FreeValue(ctx, val);
            }

            js_std_free_handlers(rt);
            JS_FreeContext(ctx);
        }
        JS_FreeRuntime(rt);
    }

    /* Preserve the reference target's bytes-to-API mapping and execution
       order in a fresh runtime, including its teardown path. */
    rt = JS_NewRuntime();
    if (rt) {
        JSContext *ctx = JS_NewContext(rt);
        if (ctx) {
            test_one_input_init(rt, ctx);
            reset_nbinterrupts();
            JSValue val = JS_Eval(ctx, (const char *)source, size,
                                  "<none>", JS_EVAL_TYPE_GLOBAL);
            free(source);
            source = NULL;

            if (!JS_IsException(val)) {
                js_std_loop(ctx);
                JS_FreeValue(ctx, val);
            }
            js_std_free_handlers(rt);
            JS_FreeContext(ctx);
        }
        JS_FreeRuntime(rt);
    }

    free(source);
    return 0;
}