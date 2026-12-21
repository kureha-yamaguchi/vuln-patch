#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

/* The runner provides the Test262 agent setup and report queue. */
#ifndef CONFIG_VERSION
#define CONFIG_VERSION "fuzz"
#endif
#define main fuzz_embedded_test262_main
#include "run-test262.c"
#undef main

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    char agent_test[512];
    namelist_t includes = {0};
    uint8_t report_count, poll_count, report_value;
    unsigned int i;
    uint8_t *null_terminated_data;

    if (size == 0 || size == SIZE_MAX)
        return 0;

    /* Each field retains its full 8-bit range. The agent always publishes
       at least one report, including when report_count is zero. */
    report_count = data[0];
    poll_count = size > 1 ? data[1] : 0;
    report_value = size > 2 ? data[2] : 0;

    snprintf(agent_test, sizeof(agent_test),
             "$262.agent.start("
             "\"$262.agent.report(String(%u));"
             "for(var i=0;i<%u;i++)$262.agent.report(String(i));"
             "$262.agent.leaving();\");"
             "for(var j=0;j<%u;j++)$262.agent.getReport();",
             (unsigned int)report_value,
             (unsigned int)report_count,
             (unsigned int)poll_count);

    /* Exercise report removal while the agent is publishing, before the
       recorded input can reach its original teardown crash. */
    run_test_buf("<agent-fuzz>", "", &includes, agent_test,
                 strlen(agent_test), NULL, JS_EVAL_TYPE_GLOBAL,
                 FALSE, FALSE, TRUE);

    rt = JS_NewRuntime();
    if (!rt)
        return 0;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /* Retrieve any reports left by the agent through the runner's actual
       report-list entry point. Stop at the first empty queue. */
    for (i = 0; i < 257; i++) {
        JSValue report = js_agent_getReport(ctx, JS_UNDEFINED, 0, NULL);
        int empty = JS_IsNull(report);
        JS_FreeValue(ctx, report);
        if (empty)
            break;
    }

    /* Preserve the reference harness's exact bytes-to-JS_Eval mapping. */
    null_terminated_data = malloc(size + 1);
    if (null_terminated_data) {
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
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}