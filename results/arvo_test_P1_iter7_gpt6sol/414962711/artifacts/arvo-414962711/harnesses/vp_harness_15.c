#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

#define CONFIG_VERSION "fuzz"
#define main fuzz_test262_unused_main
#include "run-test262.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char agent_source[1024];
    namelist_t includes;
    uint8_t *source;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    /*
     * Exercise Test262 agent shutdown before the anchored evaluation.
     * The first byte controls the complete SharedArrayBuffer length range
     * 0..255; the second controls the value written by the receiving agent.
     */
    memset(&includes, 0, sizeof(includes));
    snprintf(agent_source, sizeof(agent_source),
             "$262.agent.start("
             "\"$262.agent.receiveBroadcast(function(sab) {"
             " var view = new Uint8Array(sab);"
             " if (view.length) view[0] = %u;"
             " $262.agent.leaving();"
             "});\""
             ");"
             "$262.agent.broadcast(new SharedArrayBuffer(%u));",
             (unsigned)(size > 1 ? data[1] : data[0]),
             (unsigned)data[0]);

    run_test_buf("agent-fuzz.js", ".", &includes,
                 agent_source, strlen(agent_source), NULL,
                 JS_EVAL_TYPE_GLOBAL, FALSE, FALSE, TRUE);

    /* Preserve the reference harness's byte-for-byte PoC mapping. */
    source = malloc(size + 1);
    if (!source)
        return 0;
    memcpy(source, data, size);
    source[size] = 0;

    rt = JS_NewRuntime();
    if (!rt) {
        free(source);
        return 0;
    }
    ctx = JS_NewContext(rt);
    if (!ctx) {
        free(source);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size,
                  "<none>", JS_EVAL_TYPE_GLOBAL);
    free(source);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}