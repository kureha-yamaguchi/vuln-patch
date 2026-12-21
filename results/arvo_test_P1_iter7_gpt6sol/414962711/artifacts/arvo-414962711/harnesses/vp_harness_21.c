#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size == SIZE_MAX)
        return 0;

    uint32_t key = (uint32_t)data[0] |
                   ((uint32_t)data[1] << 8) |
                   ((uint32_t)data[2] << 16) |
                   ((uint32_t)data[3] << 24);
    uint32_t mode = (uint32_t)data[4] |
                    ((uint32_t)data[5] << 8) |
                    ((uint32_t)data[6] << 16) |
                    ((uint32_t)data[7] << 24);

    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /* Put the unmodified input in the local captured by the async frame. */
    JSValue global = JS_GetGlobalObject(ctx);
    if (!JS_IsException(global)) {
        JSValue raw = JS_NewArrayBufferCopy(ctx, data, size);
        if (!JS_IsException(raw)) {
            if (JS_SetPropertyStr(ctx, global, "__h2_capture_bytes", raw) < 0) {
                JSValue error = JS_GetException(ctx);
                JS_FreeValueRT(rt, error);
            }
        } else {
            JSValue error = JS_GetException(ctx);
            JS_FreeValueRT(rt, error);
        }
        JS_FreeValueRT(rt, global);
    } else {
        JSValue error = JS_GetException(ctx);
        JS_FreeValueRT(rt, error);
    }

    char scaffold[1024];
    int n = snprintf(
        scaffold, sizeof(scaffold),
        "(function () {"
        "  async function h2(key, mode) {"
        "    let held = { key: key, raw: globalThis.__h2_capture_bytes,"
        "                 next: null };"
        "    let close = () => held;"
        "    held.next = close;"
        "    await Promise.resolve(mode);"
        "    if (mode & 1) await Promise.resolve(close);"
        "    if (mode & 2) throw close();"
        "    return close;"
        "  }"
        "  return h2(%u, %u).catch(() => null);"
        "})()",
        (unsigned int)key, (unsigned int)mode);

    reset_nbinterrupts();
    if (n > 0 && (size_t)n < sizeof(scaffold)) {
        JSValue pending = JS_Eval(ctx, scaffold, (size_t)n,
                                  "<async-capture>", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(pending)) {
            JSValue error = JS_GetException(ctx);
            JS_FreeValueRT(rt, error);
        } else {
            /* Release the caller's promise while its async frame is pending. */
            JS_FreeValueRT(rt, pending);
        }

        global = JS_GetGlobalObject(ctx);
        if (!JS_IsException(global)) {
            (void)JS_SetPropertyStr(ctx, global, "__h2_capture_bytes",
                                    JS_NewBool(ctx, 0));
            JS_FreeValueRT(rt, global);
        } else {
            JSValue error = JS_GetException(ctx);
            JS_FreeValueRT(rt, error);
        }

        js_std_loop(ctx);
        JS_RunGC(rt);
    }

    /* Preserve the reference target's bytes-to-JS_Eval mapping for the PoC. */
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

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}