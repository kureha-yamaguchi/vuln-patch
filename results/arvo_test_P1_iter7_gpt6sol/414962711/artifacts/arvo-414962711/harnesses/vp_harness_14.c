#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

/* Build the in-memory Test262 runner into this target so its agent entry
   points, including agent shutdown, are available in the fuzz build. */
#define main quickjs_test262_runner_main
#include "run-test262.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char agent_source[768];
    namelist_t includes = {0};
    int agent_source_len;
    uint8_t *null_terminated_data;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;

    if (size < 3 || size == SIZE_MAX)
        return 0;

    /* The first three bytes retain their full ranges: shared-buffer size,
       broadcast ID, and an operation performed by the receiving agent. */
    agent_source_len = snprintf(
        agent_source, sizeof(agent_source),
        "var sab = new SharedArrayBuffer(%u);"
        "$262.agent.start("
        "'$262.agent.receiveBroadcast(function(buffer, id) {"
        "var bytes = new Uint8Array(buffer);"
        "if (bytes.length) bytes[0] ^= %u;"
        "$262.agent.leaving();"
        "});'"
        ");"
        "$262.agent.broadcast(sab, %u);"
        "sab = null;",
        (unsigned)data[0], (unsigned)data[2], (unsigned)data[1]);

    if (agent_source_len > 0 &&
        (size_t)agent_source_len < sizeof(agent_source)) {
        run_test_buf("<fuzz-agent>", "", &includes, agent_source,
                     (size_t)agent_source_len, NULL, JS_EVAL_TYPE_GLOBAL,
                     0, 0, 1);
    }

    /* Preserve the reference target's mapping of the entire recorded input
       to JS_Eval, including embedded NUL bytes and the explicit length. */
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