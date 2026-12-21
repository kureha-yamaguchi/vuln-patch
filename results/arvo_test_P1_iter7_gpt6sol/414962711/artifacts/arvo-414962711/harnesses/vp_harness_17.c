#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

#ifndef CONFIG_VERSION
#define CONFIG_VERSION "fuzz"
#endif
#define main fuzz_test262_standalone_main
#include "run-test262.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    uint8_t *source;
    namelist_t includes = {0};
    char agent_source[512];
    uint32_t report_id = 0;
    unsigned polls;
    int agent_len;
    size_t i;

    if (size == 0 || size == (size_t)-1)
        return 0;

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

    /* Preserve the reference target's exact bytes-to-evaluation mapping.
       Keep this runtime alive while the agent route is exercised. */
    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)source, size, "<none>",
                  JS_EVAL_TYPE_GLOBAL);
    free(source);

    for (i = 0; i < 4 && i < size; ++i)
        report_id |= (uint32_t)data[i] << (8 * i);
    polls = data[size > 4 ? 4 : 0];

    /* The fixed scaffold makes a report available; fuzz bytes control its
       contents and how many concurrent retrieval attempts are made. */
    agent_len = snprintf(
        agent_source, sizeof(agent_source),
        "$262.agent.start("
        "\"$262.agent.report('r%08x'); $262.agent.leaving();\");\n"
        "if (typeof $262.agent.sleep === 'function') $262.agent.sleep(1);\n"
        "for (var i = 0; i < %u; ++i) {\n"
        "  if ($262.agent.getReport() !== null) break;\n"
        "}\n"
        "$262.agent.getReport();\n",
        report_id, polls);

    if (agent_len > 0 && (size_t)agent_len < sizeof(agent_source)) {
        run_test_buf("fuzz-agent.js", "", &includes, agent_source,
                     (size_t)agent_len, NULL, JS_EVAL_TYPE_GLOBAL,
                     0, 0, 1);
    }

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}