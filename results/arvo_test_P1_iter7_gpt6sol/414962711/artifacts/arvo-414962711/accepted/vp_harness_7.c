#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static uint32_t read_u32(const uint8_t *data, size_t size, size_t pos)
{
    uint32_t value = 0;
    unsigned int i;

    for (i = 0; i < 4; i++) {
        if (pos + i < size)
            value |= (uint32_t)data[pos + i] << (8 * i);
    }
    return value;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char setup_source[] =
        "(() => {"
        "  const b = globalThis.__h5_buffer;"
        "  const a = new Uint8Array(b);"
        "  new DataView(b);"
        "  globalThis.__h5_array = a;"
        "  try {"
        "    new Uint8Array(b, globalThis.__h5_offset,"
        "                       globalThis.__h5_length).subarray(0);"
        "  } catch (_) {}"
        "  try {"
        "    new Float64Array(b, globalThis.__h5_offset,"
        "                        globalThis.__h5_length);"
        "  } catch (_) {}"
        "  if (a.length) a[0] = globalThis.__h5_byte;"
        "})()";
    JSRuntime *rt;
    JSContext *ctx;
    JSValue global, buffer, setup_result, val;
    uint8_t *null_terminated_data;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    rt = JS_NewRuntime();
    ctx = JS_NewContext(rt);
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

    /* The entire, unchanged input also backs an ArrayBuffer. The first
       bytes select unrestricted view offsets and lengths. */
    buffer = JS_NewArrayBufferCopy(ctx, data, size);
    if (!JS_IsException(buffer)) {
        global = JS_GetGlobalObject(ctx);
        JS_SetPropertyStr(ctx, global, "__h5_buffer", buffer);
        JS_SetPropertyStr(ctx, global, "__h5_offset",
                          JS_NewUint32(ctx, read_u32(data, size, 0)));
        JS_SetPropertyStr(ctx, global, "__h5_length",
                          JS_NewUint32(ctx, read_u32(data, size, 4)));
        JS_SetPropertyStr(ctx, global, "__h5_byte",
                          JS_NewUint32(ctx, read_u32(data, size, 8)));
        JS_FreeValue(ctx, global);

        reset_nbinterrupts();
        setup_result = JS_Eval(ctx, setup_source, sizeof(setup_source) - 1,
                               "<typed-array-setup>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(setup_result))
            JS_FreeValue(ctx, setup_result);

        /* Collect the temporary views while the buffer and one typed
           array remain reachable to the fuzzed program. */
        JS_RunGC(rt);
    }

    /* Preserve the reference target's exact PoC byte-to-API mapping. */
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