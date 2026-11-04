#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H1: gc_decref via JS_RunGCInternal.
 *
 * Route divergence from the reference/anchor harness:
 *   - The reference harness only reaches gc_decref via the implicit
 *     JS_FreeRuntime -> JS_RunGCInternal(rt, FALSE) teardown pass.
 *   - This harness ALSO calls the public JS_RunGC(rt) entry point, which
 *     drives JS_RunGCInternal(rt, TRUE): the weak-object-removal variant.
 *     That takes gc_remove_weak_objects -> gc_decref along a path the
 *     teardown-only pass never exercises, while the same freed-but-enlisted
 *     async/generator GC header may still sit on rt->gc_obj_list.
 *   - We evaluate the fuzz bytes in MODULE mode (JS_EVAL_TYPE_MODULE), a
 *     different parse dialect than the global anchor, then force explicit
 *     GC cycles between pumps of the job queue, so a generator/async state
 *     freed on the call path is revisited by gc_decref repeatedly.
 *
 * The fuzzer owns the whole script; we keep the reference bytes->JS_Eval
 * mapping (NUL-terminated buffer, no length prefix, size excludes the NUL).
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

    uint8_t *buf = malloc(size + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    reset_nbinterrupts();

    /* Decide eval mode from the first carved byte but give libFuzzer the
       whole range: this lets mutations flip between module and global
       dialects while keeping the PoC (global text) a valid seed. */
    int eval_flags = (buf[0] & 1) ? JS_EVAL_TYPE_MODULE : JS_EVAL_TYPE_GLOBAL;
    if (eval_flags == JS_EVAL_TYPE_MODULE)
        eval_flags |= JS_EVAL_FLAG_COMPILE_ONLY;

    JSValue val;
    if (eval_flags & JS_EVAL_TYPE_MODULE) {
        /* Compile-only first: produces a module function object that holds
           references to any generator/async bytecode. Evaluating it may
           allocate+free async func state on the generator call path. */
        val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                      JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (!JS_IsException(val)) {
            /* Force a GC pass while the compiled module is live but before
               it runs: drives JS_RunGCInternal(rt, TRUE) with freshly
               enlisted GC headers. */
            JS_RunGC(rt);
            JSValue r = JS_EvalFunction(ctx, val); /* consumes val */
            if (!JS_IsException(r)) {
                js_std_loop(ctx);
            }
            JS_FreeValue(ctx, r);
        } else {
            JS_FreeValue(ctx, val);
        }
    } else {
        val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                      JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(val)) {
            js_std_loop(ctx);
            JS_FreeValue(ctx, val);
        } else {
            JS_FreeValue(ctx, val);
        }
    }

    free(buf);

    /* NEW ROUTE: explicit public GC entry point, run repeatedly.
       Each call enters JS_RunGCInternal(rt, TRUE) -> gc_decref over the
       current rt->gc_obj_list. If the async/generator free path left a
       stale-but-enlisted header, list_del inside gc_decref writes through
       its dangling prev/next here, on a different call path than the
       JS_FreeRuntime teardown the PoC used. */
    JS_RunGC(rt);

    /* Pump any jobs an async-generator teardown may have queued, then GC
       again: this interleaves job execution with GC decref passes, a
       re-entrant use the reference harness does not perform. */
    {
        JSContext *jctx;
        int n = 0;
        while (JS_ExecutePendingJob(rt, &jctx) > 0) {
            if (++n > 64)
                break;
            JS_RunGC(rt);
        }
    }

    /* Metamorphic oracle: GC is idempotent with respect to object
       liveness. Two back-to-back GC runs with no intervening allocation
       must not change observable reachability of the global object. We
       probe this cheaply: the global object must remain a valid,
       non-undefined object across a repeated GC. A correct GC never frees
       a live, externally-held reference. */
    {
        JSValue g1 = JS_GetGlobalObject(ctx);
        JS_RunGC(rt);
        JS_RunGC(rt);
        JSValue g2 = JS_GetGlobalObject(ctx);
        if (JS_IsUndefined(g1) || JS_IsUndefined(g2)) {
            fprintf(stderr,
                "[oracle:gc-liveness] global object became undefined "
                "across repeated JS_RunGC\n");
            JS_FreeValue(ctx, g1);
            JS_FreeValue(ctx, g2);
            abort();
        }
        JS_FreeValue(ctx, g1);
        JS_FreeValue(ctx, g2);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}