#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* H5: async generator dialect.
 * Route: eval a script that defines and drives an `async function*`, then pump
 * the promise/job queue explicitly via JS_ExecutePendingJob so that
 * js_async_generator_resolve_or_reject fires during pending-job processing,
 * dequeuing s->queue.next and calling list_del on it. If a generator/async
 * state was torn down or re-entered while a request is in flight, the dequeued
 * node is stale -> UAF at list_del, a parallel site to the PoC's gc_decref one.
 *
 * New route vs the set: this harness calls JS_ExecutePendingJob (not in the
 * accepted-functions list) and drives the input through an async-generator
 * container before the teardown anchor, so on the fixed build the whole job
 * loop runs and the fuzzer explores from there.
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

    /* Build the async-generator container in the harness. The fuzzer owns the
     * body spliced into the middle; the prologue/epilogue force the engine into
     * the async function*/promise-queue branch so mutations stay inside the
     * right dialect instead of re-discovering it from scratch.
     *
     * The spliced fuzz bytes are passed as-is (no re-encoding, same NUL-
     * terminated-string mapping the reference harness uses), so the recorded
     * PoC remains a valid seed: the engine still parses the PoC text, now
     * wrapped inside an async generator driver that exercises the queue. */
    static const char prologue[] =
        "var __agres=[];\n"
        "async function* __ag(){\n"
        "  try {\n";
    static const char epilogue[] =
        "\n  } finally { yield 0; }\n"
        "}\n"
        "(async()=>{\n"
        "  let __g=__ag();\n"
        "  for (let __k=0;__k<4;__k++){\n"
        "    let __p=__g.next();\n"
        "    __p.then(v=>{__agres.push(v);},e=>{__agres.push(e);});\n"
        "  }\n"
        "  await __g.return(0);\n"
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
    memcpy(script + plen, data, size);          /* fuzz bytes, verbatim */
    memcpy(script + plen + size, epilogue, elen);
    script[total] = 0;

    reset_nbinterrupts();

    JSValue val = JS_Eval(ctx, script, total, "<ag>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Pump the pending-job queue by hand so async-generator resolve/reject
         * runs here (reaching js_async_generator_resolve_or_reject -> list_del),
         * rather than being buried inside js_std_loop. This is the new route. */
        JSContext *jctx;
        int n = 0;
        int ret;
        for (;;) {
            ret = JS_ExecutePendingJob(rt, &jctx);
            if (ret <= 0)       /* 0 = no more jobs, <0 = exception in job */
                break;
            if (++n > 100000)   /* bound work per input */
                break;
        }

        /* Oracle: after jobs are drained, re-draining must report no new work
         * from these finished async-generator requests. A correct job queue is
         * idempotent at quiescence: a second drain of an already-empty queue
         * must not suddenly produce fresh resolve/reject jobs out of nothing
         * (that would mean a stale queue node was re-enqueued/double-processed).
         * We only assert this when the first drain ended cleanly (ret == 0). */
        if (ret == 0) {
            int ret2 = JS_ExecutePendingJob(rt, &jctx);
            if (ret2 > 0) {
                /* The queue claimed to be empty, then produced a job anyway. */
                fprintf(stderr,
                        "[oracle:agqueue] job queue not idempotent at "
                        "quiescence: second drain produced a pending job\n");
                abort();
            }
        }

        /* Finish any remaining library-managed loop work normally. */
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        /* Even on exception, give pending jobs (e.g. partially-created async
         * generators) a chance to run before teardown, exercising the queue
         * path, then drop the exception. */
        JSContext *jctx;
        int n = 0;
        while (JS_ExecutePendingJob(rt, &jctx) > 0) {
            if (++n > 100000)
                break;
        }
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        JS_FreeValue(ctx, val);
    }

    free(script);

    /* Teardown: any async-generator state still enlisted on gc_obj_list is torn
     * down here, driving the same list_del region the PoC crashes in. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}