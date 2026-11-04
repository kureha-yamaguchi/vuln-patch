/* Sibling-bug harness for the QuickJS GC use-after-free region.
 * Anchor: same byte-to-API mapping as the reference fuzz_eval.c so the
 * recorded PoC still reaches JS_FreeRuntime -> JS_RunGCInternal -> gc_decref.
 * Exploration: drive the SAME bytes through JS_JSONStringify and
 * js_std_dump_error (new project functions) before teardown, opening a
 * route through JS_JSONStringify / js_std_dump_error1 into the same region.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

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

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();
    /* the final 0 does not count (as in strlen) */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* ---- EXPLORATION: new routes driven by the same parsed state ---- */

        /* Route 1: serialize the evaluation result via JS_JSONStringify.
         * This walks the resulting object graph (getters, toJSON, proxies)
         * through a public entry point no accepted harness exercises, and
         * may itself trigger GC / allocation on the live object graph. */
        JSValue json = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
        if (!JS_IsException(json)) {
            const char *s = JS_ToCString(ctx, json);
            if (s)
                JS_FreeCString(ctx, s);
        } else {
            /* stringify threw: dump the error through the patched path. */
            js_std_dump_error(ctx);
        }
        JS_FreeValue(ctx, json);

        /* Route 2: run the pending job/promise loop (may create or free
         * GC objects, async functions, etc.). */
        js_std_loop(ctx);

        JS_FreeValue(ctx, val);
    } else {
        /* Exception path: route through js_std_dump_error ->
         * js_std_dump_error1, the touched print path. */
        js_std_dump_error(ctx);
        JS_FreeValue(ctx, val);
    }

    free(null_terminated_data);

    /* Force an explicit GC pass on the live graph before teardown, giving
     * the fuzzer a second, earlier entry into JS_RunGCInternal/gc_decref
     * than the one in JS_FreeRuntime. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}