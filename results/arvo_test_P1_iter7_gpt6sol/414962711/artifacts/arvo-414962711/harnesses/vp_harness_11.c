#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <unistd.h>

static char worker_path[] = "/tmp/quickjs-fuzz-worker-XXXXXX";
static int worker_module_ready;
static int worker_module_attempted;

static const char worker_source[] =
    "import * as os from 'os';\n"
    "const parent = os.Worker.parent;\n"
    "parent.onmessage = function (event) {\n"
    "  const message = event.data;\n"
    "  const shared = message && message.shared;\n"
    "  if (shared) {\n"
    "    const bytes = new Uint8Array(shared);\n"
    "    if (bytes.length) bytes[0] ^= 1;\n"
    "  }\n"
    "  if (message && (message.flags & 1))\n"
    "    parent.postMessage({ shared: shared });\n"
    "  parent.onmessage = null;\n"
    "};\n";

static JSContext *new_worker_context(JSRuntime *rt)
{
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx)
        return NULL;

    JS_SetModuleLoaderFunc(rt, NULL, js_module_loader, NULL);
    js_init_module_std(ctx, "std");
    js_init_module_os(ctx, "os");
    return ctx;
}

static void remove_worker_module(void)
{
    if (worker_module_ready)
        unlink(worker_path);
}

static int prepare_worker_module(void)
{
    int fd;
    size_t written = 0;
    const size_t length = sizeof(worker_source) - 1;

    if (worker_module_attempted)
        return worker_module_ready;
    worker_module_attempted = 1;

    fd = mkstemp(worker_path);
    if (fd < 0)
        return 0;

    while (written < length) {
        ssize_t n = write(fd, worker_source + written, length - written);
        if (n <= 0)
            break;
        written += (size_t)n;
    }
    close(fd);

    if (written != length) {
        unlink(worker_path);
        return 0;
    }

    worker_module_ready = 1;
    atexit(remove_worker_module);
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int worker_callback_registered;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    uint8_t *source;
    int worker_started = 0;

    if (size == 0 || size == (size_t)-1)
        return 0;

    if (!worker_callback_registered) {
        js_std_set_worker_new_context_func(new_worker_context);
        worker_callback_registered = 1;
    }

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

    /*
     * Date.now() and other inputs whose first byte is even do not start a
     * thread. For worker inputs, retain the unmodified source for the
     * anchored evaluation below. These bytes independently control the SAB
     * length, whether the worker replies, and whether a second message is
     * left for worker-port cleanup.
     */
    if ((data[0] & 1) && prepare_worker_module()) {
        char scaffold[1024];
        int n;

        JS_SetModuleLoaderFunc(rt, NULL, js_module_loader, NULL);
        js_init_module_os(ctx, "os");

        n = snprintf(
            scaffold, sizeof(scaffold),
            "import * as os from 'os';\n"
            "const w = new os.Worker(\"%s\");\n"
            "globalThis.__fuzzWorker = w;\n"
            "w.onmessage = function (e) {\n"
            "  const shared = e.data && e.data.shared;\n"
            "  if (shared && shared.byteLength)\n"
            "    new Uint8Array(shared)[0] ^= 1;\n"
            "};\n"
            "const shared = new SharedArrayBuffer(%u);\n"
            "w.postMessage({ shared: shared, flags: %u });\n"
            "%s",
            worker_path,
            (unsigned)data[0],
            (unsigned)(size > 1 ? data[1] : 0),
            size > 2 && data[2]
                ? "w.postMessage({ shared: shared, flags: 0 });\n"
                : "");

        if (n > 0 && (size_t)n < sizeof(scaffold)) {
            JSValue setup = JS_Eval(ctx, scaffold, (size_t)n,
                                    "<worker-scaffold>",
                                    JS_EVAL_TYPE_MODULE);
            if (JS_IsException(setup)) {
                JSValue exception = JS_GetException(ctx);
                JS_FreeValue(ctx, exception);
            } else {
                worker_started = 1;
            }
            JS_FreeValue(ctx, setup);
        }
    }

    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size, "<none>",
                  JS_EVAL_TYPE_GLOBAL);
    free(source);

    if (!JS_IsException(val)) {
        if (!worker_started)
            js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}