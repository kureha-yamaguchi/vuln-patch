#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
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

    /*
     * Leave a suspended async frame with a captured local. Use the fuzz
     * bytes as a property name that retains its promise while the main
     * input runs; releasing the atom also exercises JS_FreeAtomRT before
     * the anchored evaluation.
     */
    static const char scaffold[] =
        "(async function () {"
        "  let captured = { value: 1 };"
        "  const read = () => captured;"
        "  await 0;"
        "  captured.value++;"
        "  return read;"
        "})()";

    JSValue promise = JS_Eval(ctx, scaffold, sizeof(scaffold) - 1,
                              "<async-closure>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(promise)) {
        JSAtom name = JS_NewAtomLen(ctx, (const char *)data, size);
        if (name != JS_ATOM_NULL) {
            JSValue global = JS_GetGlobalObject(ctx);
            if (JS_SetProperty(ctx, global, name,
                               JS_DupValue(ctx, promise)) < 0)
                JS_FreeValue(ctx, JS_GetException(ctx));
            JS_FreeValue(ctx, global);
            JS_FreeAtomRT(rt, name);
        } else {
            JS_FreeValue(ctx, JS_GetException(ctx));
        }
        JS_FreeValue(ctx, promise);
    } else {
        JS_FreeValue(ctx, JS_GetException(ctx));
    }

    /* Preserve the reference harness's exact bytes-to-evaluation mapping. */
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

        JS_RunGC(rt);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}