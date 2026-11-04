#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H8: js_free_module_def route.
 * Eval the fuzz bytes as an ES module (JS_EVAL_TYPE_MODULE) so JSModuleDef
 * objects are created and later torn down through JS_FreeContext ->
 * js_free_modules -> js_free_module_def -> list_del(&m->link), then through
 * JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del.
 *
 * This drives the SAME fuzz bytes through the module dialect (a route the
 * reference harness never takes) before reaching the known teardown sites.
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

    /* Install the libc module loader so import resolution works and
       module defs get created / linked onto the runtime module list. */
    js_std_set_module_loader_func(rt, js_module_loader, NULL);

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

    /* First route: evaluate as a module. This exercises the module
       definition / linking machinery that js_free_module_def tears down. */
    int eval_flags = JS_EVAL_TYPE_MODULE;
    /* Carve one control byte to optionally compile-only (no run), which
       leaves module defs enlisted but unevaluated at teardown time. */
    if ((data[0] & 1))
        eval_flags |= JS_EVAL_FLAG_COMPILE_ONLY;

    JSValue val = JS_Eval(ctx, (const char *)buf, size, "fuzz_module.js",
                          eval_flags);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);

    /* Second route: also drive the same bytes as a global script so that
       any generator/async state and GC objects coexist with the module
       defs on gc_obj_list before teardown. */
    reset_nbinterrupts();
    JSValue val2 = JS_Eval(ctx, (const char *)buf, size, "fuzz_global.js",
                           JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val2)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val2);

    free(buf);

    js_std_free_handlers(rt);
    /* JS_FreeContext drives js_free_modules -> js_free_module_def ->
       list_del(&m->link); JS_FreeRuntime drives the GC teardown sites. */
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}