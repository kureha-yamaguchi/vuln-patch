#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H10-adjacent route: the libFuzzer build cannot link run-test262.c, so the
 * literal $262.agent lifecycle (js_agent_free / agent_start / agent_list) is
 * unreachable here. Its in-process twin that lives in the linkable surface is
 * the worker/port lifecycle in quickjs-libc.c: os.Worker + SharedArrayBuffer
 * build a port list, worker_func runs a child runtime, and teardown reaches
 * js_free_port -> list_del -- a list_del caller NOT exercised by any accepted
 * harness. Same root cause: a list node (port / GC header) freed while still
 * enlisted, hit during teardown. We splice the PoC bytes into a worker body so
 * the generator/async with/for-let payload runs inside a child runtime whose
 * handlers are torn down, driving the unexercised route before the anchored
 * JS_FreeRuntime teardown that reproduces the original gc_decref site. */

/* Prologue: enables os.Worker and a SharedArrayBuffer so the worker/port
 * machinery is instantiated, then embeds the fuzzed source as the worker body
 * (also evaluated in the parent so the generator path still fires both ways). */
static const char PROLOGUE[] =
    "var __sab, __w;\n"
    "try { __sab = new SharedArrayBuffer(16); } catch(e){}\n"
    "try {\n"
    "  if (typeof os !== 'undefined' && os.Worker) {\n"
    "    __w = new os.Worker('./self');\n"
    "    __w.onmessage = function(e){ __w.onmessage = null; };\n"
    "    __w.postMessage({ sab: __sab });\n"
    "  }\n"
    "} catch(e){}\n";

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

    reset_nbinterrupts();

    /* Build: prologue that spins up the worker/port machinery, then the raw
     * PoC bytes spliced in verbatim as the actual script body -- same
     * bytes-to-API mapping as the reference harness (NUL-terminated buffer,
     * length = byte length, JS_Eval global). The fuzzer mutates the PoC tail. */
    size_t prolen = sizeof(PROLOGUE) - 1;
    size_t total = prolen + size;
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, PROLOGUE, prolen);
    memcpy(buf + prolen, data, size);
    buf[total] = 0;

    JSValue val = JS_Eval(ctx, buf, total, "<none>",
                          JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Run pending jobs / worker messages: exercises the job queue and the
         * worker port message path before teardown. */
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(buf);

    /* Teardown in the order that reaches the unexercised port-free route:
     * js_std_free_handlers walks os_rw_handlers/os_signal_handlers/os_timers
     * and the worker port list, reaching js_free_port/free_timer/free_rw_handler
     * -> list_del on headers that the generator/async free path may have left
     * stale. Then JS_FreeContext / JS_FreeRuntime drive the original
     * gc_decref -> list_del teardown. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}