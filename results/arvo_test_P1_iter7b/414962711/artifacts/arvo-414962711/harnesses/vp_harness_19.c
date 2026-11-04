#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H8: js_free_module_def route.
 *
 * Root cause: GC/teardown code (list_del on a GC/module header) assumes the
 * node it unlinks is still a valid, enlisted list member. The async/generator
 * free path can leave a header dangling. js_free_module_def ends in
 * list_del(&m->link), a parallel site that makes the same assumption about the
 * module being linked on the runtime's module list.
 *
 * To open a route that NO accepted harness takes, we eval the fuzz bytes as an
 * ES module (JS_EVAL_TYPE_MODULE). This causes JSModuleDef objects to be
 * created and later freed through js_free_modules -> js_free_module_def during
 * JS_FreeContext, exercising list_del(&m->link). We also register the standard
 * module loader so bare imports resolve, and drive pending jobs so that any
 * top-level await / async-generator machinery inside the module runs before
 * teardown.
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

    /* Register the libc module loader so that `import` statements inside the
     * fuzzed module source can resolve, creating additional JSModuleDef nodes
     * that must be unlinked by js_free_module_def at teardown. This is the new
     * route: module-mode eval + module loader, not touched by earlier harnesses. */
    js_std_set_module_loader_func(NULL, js_module_loader, NULL);

    /* Carve: first byte selects a secondary eval detail flag range so the
     * fuzzer can vary how the module is compiled, without clamping to a single
     * safe value. The rest is the module source. */
    uint8_t mode = data[0];
    const uint8_t *src = data + 1;
    size_t src_len = size - 1;

    uint8_t *null_terminated_data = malloc(src_len + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, src, src_len);
    null_terminated_data[src_len] = 0;

    reset_nbinterrupts();

    /* Primary anchored call: eval the fuzz bytes as an ES MODULE. This is the
     * same bytes-to-API mapping as the reference harness (raw NUL-terminated
     * buffer, length = src_len) but through the module dialect, so the recorded
     * PoC (a generator/async body) still exercises the same compile/run path
     * while JSModuleDef nodes get created and enlisted. */
    int eval_flags = JS_EVAL_TYPE_MODULE;
    /* let the fuzzer toggle strip/compile-only via the carved mode byte,
     * giving it the whole range rather than a fixed-safe choice. */
    if (mode & 0x01)
        eval_flags |= JS_EVAL_FLAG_STRIP;
    if (mode & 0x02)
        eval_flags |= JS_EVAL_FLAG_COMPILE_ONLY;

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, src_len,
                          "fuzz_module.mjs", eval_flags);

    /* Drive any pending jobs (top-level await, async generators, promise
     * reactions) so the async/generator free machinery runs while module
     * objects are still alive. This exercises the state that can later leave a
     * dangling header for list_del to touch. */
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);

    /* Also eval a second time as a GLOBAL program sharing the same context, so
     * the recorded PoC bytes (shaped for a global-eval generator/with/for-in
     * body) still reproduce their original compile/run path within this
     * module-enabled context. This keeps the anchor reachable while the module
     * route is the distinguishing addition. */
    {
        JSValue g = JS_Eval(ctx, (const char *)null_terminated_data, src_len,
                            "<none>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(g)) {
            js_std_loop(ctx);
        }
        JS_FreeValue(ctx, g);
    }

    free(null_terminated_data);

    /* Force a GC while module/generator objects may still be enlisted: this
     * runs gc_decref/gc_scan/gc_free_cycles (list_del on GC headers) before the
     * teardown-time GC, giving a second, earlier chance for a dangling header
     * from the async/generator free path to surface. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);

    /* JS_FreeContext -> js_free_modules -> js_free_module_def -> list_del(&m->link)
     * is the H8 target site; it runs here before the runtime's teardown GC. */
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    (void)initialized;
    return 0;
}