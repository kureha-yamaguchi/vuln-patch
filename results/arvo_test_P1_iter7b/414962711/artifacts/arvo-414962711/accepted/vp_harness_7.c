#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/*
 * H5: js_async_generator_resolve_or_reject
 *
 * Root cause under test: GC teardown / list_del on a GC header or queue node
 * that was already freed while still enlisted. The async-generator dialect
 * (async generator functions with await/yield) drives its own promise/request
 * queue; js_async_generator_resolve_or_reject pops s->queue.next and list_del's
 * it, assuming the queue node is valid and still linked. A torn-down or
 * re-entered async generator with a request in flight makes the dequeued node
 * stale -- a parallel copy of the same unchecked list_del assumption.
 *
 * Route: wrap the fuzzed source inside an async-generator container that
 * creates and consumes an async generator (async function star, await, for
 * await), then pump the pending job queue so the resolve/reject path runs
 * before teardown. We splice the fuzzed bytes into the generator body so
 * mutations stay inside the async-generator / promise-queue branch.
 *
 * We diverge from the reference harness by:
 *   - building an async-generator container around the fuzzed input,
 *   - explicitly pumping JS_ExecutePendingJob (job loop) so the async
 *     resolve/reject queue path fires,
 *   - invoking JS_RunGC between job steps to shake loose freed-but-enlisted
 *     GC headers along the async-generator path before final teardown.
 */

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

    /* Container that forces the async-generator (async function*) dialect and
     * drives its promise/request queue. The fuzzed bytes form the body of the
     * async generator so mutations explore the queue / resolve-reject branch. */
    static const char prologue[] =
        "(async function(){\n"
        "  async function* __ag(){\n";
    static const char epilogue[] =
        "\n  }\n"
        "  let __it = __ag();\n"
        "  try {\n"
        "    for (let __k = 0; __k < 4; __k++) {\n"
        "      let __r = await __it.next(__k);\n"
        "      if (__r && __r.done) break;\n"
        "    }\n"
        "  } catch (e) {}\n"
        "  try { if (__it.return) await __it.return(0); } catch (e) {}\n"
        "})();\n";

    size_t plen = sizeof(prologue) - 1;
    size_t elen = sizeof(epilogue) - 1;
    size_t total = plen + size + elen;

    char *script = (char *)malloc(total + 1);
    if (!script) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(script, prologue, plen);
    memcpy(script + plen, data, size);
    memcpy(script + plen + size, epilogue, elen);
    script[total] = 0;

    reset_nbinterrupts();

    JSValue val = JS_Eval(ctx, script, total, "<async-gen>", JS_EVAL_TYPE_GLOBAL);
    free(script);

    if (!JS_IsException(val)) {
        /* Pump the pending job queue so async-generator resolve/reject
         * requests are dequeued (list_del on s->queue.next) and run.
         * Interleave GC to surface freed-but-enlisted headers on the
         * async-generator path before final teardown. */
        JSContext *jctx;
        int n = 0;
        for (;;) {
            int r = JS_ExecutePendingJob(JS_GetRuntime(ctx), &jctx);
            if (r <= 0)
                break;
            if ((++n & 3) == 0)
                JS_RunGC(rt);
            if (n > 10000)
                break;
        }
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}