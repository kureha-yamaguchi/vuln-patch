/* Variant-analysis harness for quickjs GC use-after-free (list_del via gc_decref).
 * Keeps the reference byte-to-API mapping (JS_Eval global, (data,size), NUL-term)
 * then opens a new route into the GC region via explicit JS_RunGC cycles and a
 * second module-mode evaluation of the same bytes, so the GC walks the live
 * async/generator objects before JS_FreeRuntime does.
 */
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

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
    }

    /* ---- NEW ROUTE 1: run the GC explicitly on the live post-eval state ----
     * This reaches gc_decref / gc_scan / gc_free_cycles / list_del through
     * JS_RunGC() rather than only through JS_FreeRuntime(). A stale GC-object
     * link left behind by the async_func_init free path (the root cause) can
     * be hit here, at a different innermost call site / different ref_count
     * configuration, because the objects are still live when the GC walks them. */
    JS_RunGC(rt);

    JS_FreeValue(ctx, val);

    /* ---- NEW ROUTE 2: re-evaluate the same bytes in MODULE mode -------------
     * Module evaluation constructs async/generator closures through a different
     * compilation path. COMPILE_ONLY avoids immediate execution, leaving the
     * module function object (with its GC link and any freed internal buffers)
     * on gc_obj_list to be swept by the subsequent GC passes. */
    reset_nbinterrupts();
    JSValue mod = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<mod>", JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(mod)) {
        /* force another GC sweep with the module object still referenced */
        JS_RunGC(rt);
    }
    JS_FreeValue(ctx, mod);

    /* Second explicit collection after dropping the references above. */
    JS_RunGC(rt);

    free(null_terminated_data);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}