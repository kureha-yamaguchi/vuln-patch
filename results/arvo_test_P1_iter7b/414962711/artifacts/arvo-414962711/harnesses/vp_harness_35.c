#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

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

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       raw bytes, NUL-terminated, length = size, global eval. */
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

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        /* Let pending async/generator jobs run so the async_func_init /
           js_generator_function_call path (the one that frees the backing
           storage while its GC header stays enlisted) actually executes. */
        js_std_loop(ctx);

        /* NEW ROUTE: drive the gc_scan pass over the (possibly corrupted)
           gc_obj_list through the public JS_RunGC entry point, WHILE the
           context is still live.  This reaches:
               JS_RunGC -> JS_RunGCInternal -> gc_scan -> gc_scan_incref_child
           i.e. the H2 site, along a call chain that does NOT go through
           JS_FreeRuntime.  Any node whose ref_count is resurrected to 1
           during gc_scan hits list_del/list_add_tail on its ->link; a
           freed-but-enlisted generator/async header is a dangling node here.

           Run it more than once: the first GC may reshape the list state,
           the second visits the resurrected members again. */
        JS_RunGC(rt);
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    /* Teardown (same as reference; also drives the JS_FreeRuntime GC path). */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}