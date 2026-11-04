#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H9: JS_FreeContext route.
 *
 * Root cause: the async/generator function path frees an object's backing
 * storage while its GC header remains enlisted on rt->gc_obj_list; the GC
 * teardown (reached via JS_FreeContext -> js_free_modules / object frees, and
 * ultimately via JS_FreeRuntime's JS_RunGCInternal) then does list_del on a
 * dangling node.
 *
 * This harness keeps the reference harness's exact byte-to-API mapping for the
 * recorded PoC (raw bytes, NUL-terminated, length==size, JS_EVAL_TYPE_GLOBAL),
 * but drives a DIFFERENT teardown ordering: it creates an extra context ref via
 * JS_DupContext and frees contexts explicitly in a different order relative to
 * the runtime, so the stale generator/async GC header is encountered on the
 * JS_FreeContext teardown path rather than only on JS_FreeRuntime.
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

    /* New route: take an extra reference to the context, forcing a distinct
       ref-count driven teardown ordering inside JS_FreeContext. */
    JSContext *ctx2 = JS_DupContext(ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        JS_FreeContext(ctx2);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* EXACT byte-to-API mapping copied from the reference harness so the
       recorded PoC remains a valid seed. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);

    /* Explore the H9 teardown path: free one context reference first (this
       only decrements the ref count), then the second reference actually tears
       down the context's modules/shapes/objects (js_free_modules and the
       object free paths each reach list_del). Any stale generator/async GC
       header enlisted on gc_obj_list is encountered here. Finally JS_FreeRuntime
       runs the GC teardown over whatever remains. */
    JS_FreeContext(ctx2);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}