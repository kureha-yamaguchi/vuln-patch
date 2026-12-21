#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <unistd.h>

/* worker_func needs a context factory before any os.Worker is created. */
static JSContext *new_worker_context(JSRuntime *rt)
{
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx)
        return NULL;
    js_init_module_std(ctx, "std");
    js_init_module_os(ctx, "os");
    return ctx;
}

static const char worker_source[] =
    "import * as os from 'os';\n"
    "os.Worker.parent.onmessage = function(e) {\n"
    "  const bytes = new Uint8Array(e.data.buffer);\n"
    "  if (bytes.length) bytes[0] ^= e.data.mode;\n"
    "  os.Worker.parent.postMessage(e.data.buffer);\n"
    "  os.Worker.parent.onmessage = null;\n"
    "};\n";

static char worker_path[] = "/tmp/quickjs-fuzz-worker-XXXXXX";
static int worker_ready;

static void init_worker_module(void)
{
    static int initialized;
    int fd;
    size_t offset = 0;

    if (initialized)
        return;
    initialized = 1;

    js_std_set_worker_new_context_func(new_worker_context);

    fd = mkstemp(worker_path);
    if (fd < 0)
        return;

    while (offset < sizeof(worker_source) - 1) {
        ssize_t n = write(fd, worker_source + offset,
                          sizeof(worker_source) - 1 - offset);
        if (n <= 0)
            break;
        offset += (size_t)n;
    }
    if (close(fd) != 0 || offset != sizeof(worker_source) - 1)
        return;

    /* Keep the file available: worker_func opens it asynchronously. */
    worker_ready = 1;
}

static void exercise_worker(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    JSValue global, value;
    char source[1024];
    int source_len;

    if (!worker_ready)
        return;

    rt = JS_NewRuntime();
    if (!rt)
        return;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return;
    }

    test_one_input_init(rt, ctx);
    JS_SetCanBlock(rt, 1);
    js_init_module_os(ctx, "os");

    global = JS_GetGlobalObject(ctx);
    value = JS_NewArrayBufferCopy(ctx, data, size);
    if (!JS_IsException(value)) {
        JS_SetPropertyStr(ctx, global, "__fuzz_worker_bytes", value);
        JS_SetPropertyStr(ctx, global, "__fuzz_worker_mode",
                          JS_NewUint32(ctx, size > 1 ? data[1] : 0));

        source_len = snprintf(
            source, sizeof(source),
            "import * as os from 'os';\n"
            "const input = globalThis.__fuzz_worker_bytes;\n"
            "const shared = new SharedArrayBuffer(input.byteLength);\n"
            "new Uint8Array(shared).set(new Uint8Array(input));\n"
            "const worker = new os.Worker('%s');\n"
            "worker.onmessage = function(e) {\n"
            "  globalThis.__fuzz_worker_reply = e.data;\n"
            "  worker.onmessage = null;\n"
            "};\n"
            "worker.postMessage({buffer: shared,"
            " mode: globalThis.__fuzz_worker_mode});\n",
            worker_path);

        if (source_len > 0 && (size_t)source_len < sizeof(source)) {
            value = JS_Eval(ctx, source, (size_t)source_len,
                            "<fuzz-worker>", JS_EVAL_TYPE_MODULE);
            if (JS_IsException(value)) {
                JSValue exception = JS_GetException(ctx);
                JS_FreeValue(ctx, exception);
            } else {
                JS_FreeValue(ctx, value);
                /* Drain the reply and let both message handlers close. */
                js_std_loop(ctx);
            }
        }
    } else {
        JSValue exception = JS_GetException(ctx);
        JS_FreeValue(ctx, exception);
    }
    JS_FreeValue(ctx, global);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    uint8_t *null_terminated_data;
    JSValue val;

    if (size == 0)
        return 0;

    init_worker_module();

    /*
     * Exercise worker-message ownership in a separate runtime so draining
     * its thread cannot change the recorded input's evaluation or GC state.
     * The SAB holds the unmodified fuzz bytes; the next byte controls the
     * worker's use of the shared message.
     */
    if ((data[0] & 15) == 1)
        exercise_worker(data, size);

    /* Preserve the reference target's byte-to-JS_Eval mapping and teardown. */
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