#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * Sibling-route harness for the quickjs GC use-after-free in
 * list_del / gc_decref / JS_RunGCInternal.
 *
 * Root cause: a GC object (async/generator function state) is freed
 * (async_func_init js_free path) while its list node is still linked
 * into a GC list, so later GC traversal (gc_decref -> list_del) writes
 * through a dangling link.
 *
 * The anchored crash is reached via JS_FreeRuntime -> JS_RunGCInternal.
 * This harness drives the SAME parsed state into gc_decref/list_del
 * through the *public* JS_RunGC entry point, repeatedly and both in
 * global and module eval modes, BEFORE the teardown GC. On a fixed
 * build the whole thing runs and the fuzzer explores module-mode
 * async/generator object graphs that the global-only reference harness
 * never built.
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

    /* Same bytes-to-API mapping as the reference harness:
       NUL-terminated copy, raw length (no prefix / re-encoding). */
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

    /* Route 1: global eval (anchors the PoC), then force GC explicitly
       via the public JS_RunGC entry point so gc_decref / list_del run
       while the async/generator GC objects created by evaluation are
       still alive -- a path into the touched region that does NOT go
       through JS_FreeRuntime. */
    JSValue v1 = JS_Eval(ctx, (const char *)buf, size, "<none>",
                         JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(v1)) {
        /* let pending async/generator jobs run so their function state
           objects populate the GC lists */
        js_std_loop(ctx);
    }

    /* Drive the parsed state into gc_decref/list_del via JS_RunGC.
       Run it twice: an idempotence-style metamorphic expectation --
       a correct GC leaves the object graph self-consistent, so a
       second immediate collection must also complete without the
       sanitizer tripping. If the first pass corrupted a GC list, the
       second pass walks the damaged links. */
    JS_RunGC(rt);
    JS_RunGC(rt);

    JS_FreeValue(ctx, v1);

    /* Route 2: module eval of the SAME bytes. Module mode constructs a
       different async-function / top-level-await object graph, giving
       gc_decref a different set of children to traverse. Reuse the same
       context so both object graphs coexist on the GC lists. */
    reset_nbinterrupts();
    JSValue v2 = JS_Eval(ctx, (const char *)buf, size, "<module>",
                         JS_EVAL_TYPE_MODULE);
    if (!JS_IsException(v2)) {
        js_std_loop(ctx);
    }

    /* Force collection again with the module-built objects present. */
    JS_RunGC(rt);

    JS_FreeValue(ctx, v2);

    free(buf);

    /* Final teardown GC (the originally reported route). */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}