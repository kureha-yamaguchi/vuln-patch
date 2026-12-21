#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

static char worker_path[] = "/tmp/quickjs-fuzz-worker-XXXXXX";
static int worker_ready;
static int worker_initialized;

static void init_worker_module(void)
{
    static const char module_source[] =
        "import * as os from 'os';\n"
        "const port = os.Worker.parent;\n"
        "port.onmessage = function (event) {\n"
        "  const message = event.data;\n"
        "  const view = new Uint8Array(message.shared);\n"
        "  if (view.length) view[message.mode % view.length] ^= message.mode;\n"
        "  port.postMessage({\n"
        "    shared: message.shared,\n"
        "    payload: (message.mode & 1) ? message.payload : null,\n"
        "    mode: message.mode\n"
        "  });\n"
        "  port.onmessage = null;\n"
        "};\n";
    int fd;
    FILE *file;
    int ok;

    if (worker_initialized)
        return;
    worker_initialized = 1;

    fd = mkstemp(worker_path);
    if (fd < 0)
        return;

    file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        remove(worker_path);
        return;
    }

    ok = fwrite(module_source, 1, sizeof(module_source) - 1, file) ==
         sizeof(module_source) - 1;
    if (fclose(file) != 0)
        ok = 0;
    if (!ok) {
        remove(worker_path);
        return;
    }

    worker_ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    JSValue value;
    uint8_t *null_terminated_data;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    init_worker_module();

    rt = JS_NewRuntime();
    if (!rt)
        return 0;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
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

    if (worker_ready) {
        JSValue global = JS_GetGlobalObject(ctx);
        JS_SetPropertyStr(ctx, global, "__fuzzBytes",
                          JS_NewArrayBufferCopy(ctx, data, size));
        JS_FreeValue(ctx, global);

        /*
         * The first two source bytes select the full 16-bit SAB size; the
         * third selects message contents. The entire source is still passed
         * unchanged to the anchored JS_Eval below.
         */
        unsigned sab_size = (unsigned)data[0];
        unsigned mode = size > 2 ? (unsigned)data[2] : 0;
        char setup[1024];
        int setup_len;

        if (size > 1)
            sab_size |= (unsigned)data[1] << 8;

        setup_len = snprintf(
            setup, sizeof(setup),
            "import * as os from 'os';\n"
            "const worker = new os.Worker('%s');\n"
            "globalThis.__fuzzWorker = worker;\n"
            "worker.onmessage = function (event) {\n"
            "  globalThis.__fuzzReply = event.data;\n"
            "  worker.onmessage = null;\n"
            "};\n"
            "const shared = new SharedArrayBuffer(%u);\n"
            "globalThis.__fuzzShared = shared;\n"
            "const bytes = new Uint8Array(shared);\n"
            "if (bytes.length) bytes[0] = %u;\n"
            "worker.postMessage({shared, payload: globalThis.__fuzzBytes,"
            " mode: %u});\n"
            "worker.postMessage({shared, payload: globalThis.__fuzzBytes,"
            " mode: %u});\n",
            worker_path, sab_size, mode, mode, mode);

        if (setup_len > 0 && (size_t)setup_len < sizeof(setup)) {
            value = JS_Eval(ctx, setup, (size_t)setup_len,
                            "<worker-setup>", JS_EVAL_TYPE_MODULE);
            if (JS_IsException(value)) {
                JSValue exception = JS_GetException(ctx);
                JS_FreeValue(ctx, exception);
            }
            JS_FreeValue(ctx, value);
        }
    }

    reset_nbinterrupts();
    value = JS_Eval(ctx, (const char *)null_terminated_data, size,
                    "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(value))
        js_std_loop(ctx);
    JS_FreeValue(ctx, value);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}