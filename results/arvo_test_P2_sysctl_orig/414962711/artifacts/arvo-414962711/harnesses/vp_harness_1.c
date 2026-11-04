#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * Sibling-bug harness for the JS_PrintValue / GC-during-free root cause.
 *
 * Root cause (from the recorded PoC): an async/generator function frame
 * frees an async_func object (async_func_init -> js_free) whose GC header
 * is still linked into rt->gc_obj_list, so a later GC pass (gc_decref ->
 * list_del, reached from JS_FreeRuntime -> JS_RunGCInternal) walks a
 * dangling list node -> heap-use-after-free WRITE.
 *
 * The reference harness drives JS_Eval then js_std_loop then teardown.
 * This harness keeps that exact bytes->API mapping (NUL-terminated source
 * passed straight into JS_Eval) so the recorded PoC stays valid, but it
 * diverges by:
 *   - exercising the GC route explicitly via JS_RunGC after evaluation
 *     (route-in: JS_RunGC -> JS_RunGCInternal -> gc_decref -> list_del),
 *   - driving the exception-dump region (js_std_dump_error ->
 *     js_std_dump_error1, a patched function) when evaluation throws,
 *   - running js_std_loop so pending jobs/async frames settle before the
 *     final JS_FreeRuntime GC pass that originally crashed.
 *
 * All of these are different call sequences into the same touched region,
 * so a mutation of the PoC that frees an object while it is still queued
 * for GC can surface along any of them.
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

    /* First byte selects which evaluation mode we drive the parsed state
       through, so the fuzzer can route the same input into module vs
       global eval — both reach async/generator frame construction. */
    int eval_flags = JS_EVAL_TYPE_GLOBAL;
    if ((data[0] & 1) && size > 1) {
        /* module mode compiles then (on success) runs; still async-capable */
        eval_flags = JS_EVAL_TYPE_MODULE;
    }

    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>", eval_flags);
    free(buf);

    if (JS_IsException(val)) {
        /* Drive the patched exception-dump region. This reaches
           js_std_dump_error -> js_std_dump_error1 (JS_PrintValue in the
           fixed version), another touched function tied to the same fix. */
        js_std_dump_error(ctx);
    } else {
        /* Let pending jobs / async function frames run. This is where an
           async_func object can be freed while its GC header is still
           linked. */
        js_std_loop(ctx);

        /* Explicitly exercise the GC route-in that the original crash
           walked during teardown, but while the context is still live so
           a dangling gc_obj_list node is hit earlier. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    }

    /* Run the GC once more after any dump/free to stress the same
       gc_decref -> list_del path with freshly mutated object graph. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    /* Final teardown GC pass: the frame the original PoC crashed in. */
    JS_FreeRuntime(rt);
    return 0;
}