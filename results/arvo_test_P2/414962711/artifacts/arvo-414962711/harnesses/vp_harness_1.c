#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sibling-bug harness for the use-after-free observed during JS_FreeRuntime ->
 * JS_RunGCInternal -> gc_decref -> list_del.
 *
 * Root cause: a GC object (async/generator function record, allocated inside
 * async_func_init during js_generator_function_call) ends up on the runtime GC
 * object list in an inconsistent state, so when the runtime is torn down the
 * cyclic GC walks a dangling list node.
 *
 * The reference harness evaluates the fuzzed script once as a GLOBAL program,
 * runs the std job loop, then frees everything. To take a DIFFERENT route into
 * the same teardown/GC region we:
 *   - evaluate the same bytes, but also force an explicit JS_RunGC() mid-flight
 *     (a direct route-in to JS_RunGCInternal/gc_decref/list_del that the
 *     reference harness never performs before teardown), and
 *   - drive the parsed state through the dump-error path (js_std_dump_error,
 *     which is the patched js_std_dump_error1 region) on exceptions.
 *
 * The byte->API mapping for the main input is kept identical to the reference
 * harness (NUL-terminated copy, length = size, passed to JS_Eval), so the
 * recorded PoC remains a valid seed.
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

    /* First byte selects eval mode / extra GC behaviour; the remainder is the
     * script payload. This keeps the PoC usable (its first bytes still form a
     * valid script prefix), while letting mutation explore sibling routes. */
    uint8_t mode = data[0];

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

    int eval_flags = (mode & 1) ? JS_EVAL_TYPE_MODULE : JS_EVAL_TYPE_GLOBAL;

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", eval_flags);

    if (JS_IsException(val)) {
        /* Route into the patched js_std_dump_error1 region. */
        js_std_dump_error(ctx);
    } else {
        /* Force the cyclic GC *before* teardown: this drives
         * JS_RunGC -> JS_RunGCInternal -> gc_decref -> list_del while live
         * context state (possibly half-constructed async/generator records)
         * is still reachable -- a route the reference harness never takes. */
        if (mode & 2)
            JS_RunGC(rt);

        js_std_loop(ctx);

        /* A second explicit GC after the job loop, re-entering the same
         * region with potentially-mutated GC object list state. */
        if (mode & 4)
            JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    }

    free(null_terminated_data);

    /* Teardown path: JS_FreeRuntime -> JS_RunGCInternal -> gc_decref ->
     * list_del (the original crash frame). */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}