#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <unistd.h>

static char worker_path[] = "/tmp/quickjs_fuzz_worker_XXXXXX";
static int worker_module_ready;

static JSContext *new_worker_context(JSRuntime *rt)
{
    JSContext *ctx = JS_NewContext(rt);
    if (ctx != NULL) {
        js_std_add_helpers(ctx, 0, NULL);
        js_init_module_std(ctx, "std");
        js_init_module_os(ctx, "os");
    }
    return ctx;
}

static void prepare_worker_module(void)
{
    static int attempted;
    static const char module_source[] =
        "import * as os from 'os';\n"
        "const parent = os.Worker.parent;\n"
        "parent.onmessage = function (event) {\n"
        "  parent.postMessage(event.data);\n"
        "  parent.onmessage = null;\n"
        "};\n";

    if (attempted)
        return;
    attempted = 1;

    js_std_set_worker_new_context_func(new_worker_context);

    int fd = mkstemp(worker_path);
    if (fd < 0)
        return;

    FILE *file = fdopen(fd, "wb");
    if (file == NULL) {
        close(fd);
        remove(worker_path);
        return;
    }

    size_t length = sizeof(module_source) - 1;
    int written = fwrite(module_source, 1, length, file) == length;
    int closed = fclose(file) == 0;
    if (!written || !closed) {
        remove(worker_path);
        return;
    }
    worker_module_ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    prepare_worker_module();

    JSRuntime *rt = JS_NewRuntime();
    if (rt == NULL)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (ctx == NULL) {
        JS_FreeRuntime(rt);
        return 0;
    }

    test_one_input_init(rt, ctx);
    JS_SetModuleLoaderFunc(rt, NULL, js_module_loader, NULL);

    /*
     * The PoC's first byte selects this route. The first two bytes supply
     * the entire 16-bit SharedArrayBuffer length range; the complete input
     * is also copied into the message without changing the later JS_Eval
     * input.
     */
    int worker_started = 0;
    if (worker_module_ready && size >= 4 && (data[0] & 1)) {
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue bytes = JS_NewArrayBufferCopy(ctx, data, size);

        if (!JS_IsException(global) && !JS_IsException(bytes) &&
            JS_SetPropertyStr(ctx, global, "__fuzz_worker_input", bytes) >= 0) {
            unsigned sab_length = ((unsigned)data[0] << 8) | data[1];
            char script[2048];
            int length = snprintf(
                script, sizeof(script),
                "import * as os from 'os';\n"
                "const src = new Uint8Array(globalThis.__fuzz_worker_input);\n"
                "const sab = new SharedArrayBuffer(%u);\n"
                "new Uint8Array(sab).set(src.subarray(0, sab.byteLength));\n"
                "const worker = new os.Worker('%s');\n"
                "worker.onmessage = function (event) {\n"
                "  worker.onmessage = null;\n"
                "};\n"
                "const send = () => worker.postMessage({"
                "sab: sab, alias: sab, bytes: globalThis.__fuzz_worker_input,"
                "tag: %u});\n"
                "if (%u & 1) Promise.resolve().then(send);\n"
                "else send();\n",
                sab_length, worker_path, (unsigned)data[2],
                (unsigned)data[3]);

            if (length > 0 && (size_t)length < sizeof(script)) {
                JSValue result = JS_Eval(ctx, script, (size_t)length,
                                         "<fuzz-worker>",
                                         JS_EVAL_TYPE_MODULE);
                if (JS_IsException(result)) {
                    JSValue exception = JS_GetException(ctx);
                    JS_FreeValue(ctx, exception);
                } else {
                    worker_started = 1;
                }
                JS_FreeValue(ctx, result);
            }
        } else {
            if (!JS_IsException(bytes))
                JS_FreeValue(ctx, bytes);
            JSValue exception = JS_GetException(ctx);
            JS_FreeValue(ctx, exception);
        }
        if (!JS_IsException(global))
            JS_FreeValue(ctx, global);
    }

    uint8_t *null_terminated_data = malloc(size + 1);
    if (null_terminated_data != NULL) {
        memcpy(null_terminated_data, data, size);
        null_terminated_data[size] = 0;

        reset_nbinterrupts();
        JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                              "<none>", JS_EVAL_TYPE_GLOBAL);
        free(null_terminated_data);

        /* Drain a started worker even when the fuzzed source throws. */
        if (worker_started || !JS_IsException(val))
            js_std_loop(ctx);
        if (!JS_IsException(val))
            JS_FreeValue(ctx, val);
    } else if (worker_started) {
        js_std_loop(ctx);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}