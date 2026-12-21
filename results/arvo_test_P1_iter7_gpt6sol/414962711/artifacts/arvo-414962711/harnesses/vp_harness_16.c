#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

/* Use the project's Test262 runner so its agent and report APIs are present. */
#define main fuzz_unused_test262_main
#include "run-test262.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char agent_source[512];
    char *source, *runner_source;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    uint32_t report_id = 0;
    unsigned polls, delay;
    int n;
    size_t i;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    /*
     * Keep the entire range of the selected bytes: they control when the
     * agent reports, how often the main thread polls, and the report value.
     */
    polls = ((unsigned)data[0] + 1) * 64;
    delay = size > 1 ? (unsigned)data[1] : 0;
    for (i = 0; i < size && i < 4; i++)
        report_id |= (uint32_t)data[i] << (8 * i);

    n = snprintf(agent_source, sizeof(agent_source),
                 "$262.agent.start('"
                 "for(var k=0;k<%u;k++){};"
                 "$262.agent.report(\"%08x\");"
                 "$262.agent.leaving();"
                 "');"
                 "for(var i=0;i<%u;i++){"
                 "if($262.agent.getReport()!==null)break;"
                 "}",
                 delay, (unsigned)report_id, polls);
    if (n < 0 || (size_t)n >= sizeof(agent_source))
        return 0;

    source = malloc(size + 1);
    runner_source = malloc(size + 1);
    if (!source || !runner_source) {
        free(source);
        free(runner_source);
        return 0;
    }
    memcpy(source, data, size);
    source[size] = 0;
    memcpy(runner_source, data, size);
    runner_source[size] = 0;

    /* Report production and retrieval run concurrently in the Test262 API. */
    run_test_buf("<agent-probe>", NULL, NULL, agent_source,
                 (size_t)n, NULL, JS_EVAL_TYPE_GLOBAL, 0, 0, 1);

    /* Give the same, unmodified source bytes to the agent-enabled runner. */
    run_test_buf("<agent-input>", NULL, NULL, runner_source,
                 size, NULL, JS_EVAL_TYPE_GLOBAL, 0, 0, 1);
    free(runner_source);

    /* Preserve the reference target's direct evaluation and teardown path. */
    rt = JS_NewRuntime();
    if (!rt) {
        free(source);
        return 0;
    }
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        free(source);
        return 0;
    }
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();
    val = JS_Eval(ctx, source, size, "<none>", JS_EVAL_TYPE_GLOBAL);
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