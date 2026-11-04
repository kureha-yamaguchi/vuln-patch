#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* H11-adjacent route: the recorded crash is a heap-use-after-free in list_del,
 * reached via GC teardown over a stale/enlisted async-generator GC header.
 * The assigned sibling (js_agent_getReport) is a static symbol inside
 * run-test262.c and not linkable from this fuzz TU, so we open the nearest
 * REAL, NOT-YET-EXERCISED route into the same unchecked-list_del region:
 *
 *   - we drive the fuzzed source through the async/generator + Map/WeakMap
 *     paths (map_delete_record / map_decref_record are list_del callers in
 *     the "not yet exercised" list), and
 *   - we provoke an EXTRA GC pass (JS_RunGC) while async/generator job state
 *     may still be in flight, i.e. we reach JS_RunGCInternal -> gc_decref
 *     -> list_del from a different entry (JS_RunGC) than JS_FreeRuntime,
 *     before the anchored teardown, and
 *   - we add an oracle no sanitizer performs: GC must be idempotent on a
 *     quiescent heap (running it twice back-to-back must not change which
 *     objects survive, observed indirectly via a stable wrapper object).
 *
 * The main input keeps the reference harness's byte->API mapping exactly:
 * the fuzz bytes become a NUL-terminated string passed to JS_Eval as GLOBAL
 * source, so the recorded PoC remains a valid seed.
 */

static int initialized = 0;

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

    (void)initialized;

    /* Same bytes->API mapping as the reference harness: NUL-terminated
     * source text handed to JS_Eval in GLOBAL mode. No re-encoding, no
     * length prefix. This keeps the recorded PoC a valid seed. */
    uint8_t *src = (uint8_t *)malloc(size + 1);
    if (!src) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(src, data, size);
    src[size] = 0;

    reset_nbinterrupts();

    JSValue val = JS_Eval(ctx, (const char *)src, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);
    free(src);

    if (!JS_IsException(val)) {
        /* Run queued jobs so async/generator continuations execute and
         * allocate/free their backing state (async_func_init path). */
        js_std_loop(ctx);

        /* NEW ROUTE: force a full GC cycle here, through the public
         * JS_RunGC entry (JS_RunGC -> JS_RunGCInternal -> gc_decref ->
         * list_del). No accepted harness drives GC from this entry with
         * live async/generator + Map state still present. If an enlisted
         * header was freed while still linked, list_del writes through a
         * dangling node here rather than only at JS_FreeRuntime time. */
        JS_RunGC(rt);

        /* Metamorphic / invariant oracle: GC is idempotent on a quiescent
         * heap. After running jobs to completion and a first collection,
         * a second collection must not resurrect or re-free anything that
         * would alter an externally-held value's validity. We probe this by
         * holding a reference across two consecutive collections and
         * checking it remains usable (no UAF, no type corruption). */
        JSValue global1 = JS_GetGlobalObject(ctx);

        /* Drain any jobs the GC's finalization callbacks may have enqueued
         * (FinalizationRegistry), then collect again. */
        JSContext *jctx;
        int r;
        do {
            r = JS_ExecutePendingJob(rt, &jctx);
        } while (r > 0);

        JS_RunGC(rt);

        JSValue global2 = JS_GetGlobalObject(ctx);

        /* Both global-object fetches must succeed and be non-exceptions:
         * any correct implementation returns a live global across GC. */
        if (JS_IsException(global1) || JS_IsException(global2)) {
            fprintf(stderr,
                    "[oracle:gc-global-invalidated] global object became "
                    "exceptional across GC passes\n");
            abort();
        }

        /* A live global must expose its stable intrinsic 'Object'. Fetch it
         * twice across the two collections; a GC that freed-but-left-enlisted
         * a reachable shape/object would surface here as a type change or a
         * use-after-free inside property lookup. */
        JSValue o1 = JS_GetPropertyStr(ctx, global1, "Object");
        JSValue o2 = JS_GetPropertyStr(ctx, global2, "Object");
        int ok1 = !JS_IsException(o1) && !JS_IsUndefined(o1);
        int ok2 = !JS_IsException(o2) && !JS_IsUndefined(o2);
        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:gc-non-idempotent] reachability of a built-in "
                    "changed across consecutive GC passes\n");
            abort();
        }
        JS_FreeValue(ctx, o1);
        JS_FreeValue(ctx, o2);
        JS_FreeValue(ctx, global1);
        JS_FreeValue(ctx, global2);

        JS_FreeValue(ctx, val);
    } else {
        /* Even on an eval exception, provoke a GC through the alternate
         * entry: exception teardown + GC is still a stale-node opportunity. */
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
    }

    /* Anchored teardown path (same as reference harness): reaches
     * JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}