#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Sibling-route harness for heap-use-after-free@list_del / gc_decref.
 *
 * Root cause: an object whose GC link still lives on rt->gc_obj_list can have
 * its backing memory released early (async_func_init free path), so the final
 * JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del walk touches a
 * freed list node.
 *
 * New route: drive the SAME fuzzed bytes through MODULE evaluation (top-level
 * await / async scheduling takes a different path than global eval), run the
 * pending job loop, then force explicit JS_RunGC passes BEFORE teardown so the
 * GC list is walked repeatedly while the runtime is still live. This reaches
 * JS_RunGC (route-in) which no prior accepted harness exercised as a mid-life
 * collection, and exercises gc_scan / gc_free_cycles on the async state.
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

    /* Route 1: evaluate the PoC bytes as a MODULE (compile only then run),
       which routes top-level async / await through async_func machinery. */
    JSValue mod = JS_Eval(ctx, (const char *)buf, size, "<module>",
                          JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(mod)) {
        /* Instantiate + evaluate the compiled module value. */
        JSValue ev = JS_EvalFunction(ctx, mod);
        if (!JS_IsException(ev)) {
            /* Drain enqueued jobs: this is where async function states get
               created, resumed and torn down -- the exact window in which a
               gc_obj_list link can go stale. */
            js_std_loop(ctx);
            JS_FreeValue(ctx, ev);
        } else {
            JS_FreeValue(ctx, ev);
        }
    } else {
        JS_FreeValue(ctx, mod);
    }

    /* Route 2: also feed the same bytes through plain global eval so both
       entry paths share the runtime's GC object list. */
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<global>",
                          JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(buf);

    /* Mid-life explicit GC: walk gc_obj_list while the runtime is still alive.
       If an async function state freed its backing store but left its link on
       the list, this touches the stale node here (reaching gc_decref/list_del
       via JS_RunGC rather than only via JS_FreeRuntime teardown). */
    JS_RunGC(rt);

    /* Oracle: a correct GC leaves gc_obj_list in a consistent state, so a
       second collection must also complete without corrupting it. If the first
       pass only partially resolved cycles and left a dangling link, the second
       pass reaches it again. This is idempotence of collection: running GC
       twice in a row must be safe and equivalent to running it once. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    /* Final teardown path -- the originally reported crash site. */
    JS_FreeRuntime(rt);
    return 0;
}