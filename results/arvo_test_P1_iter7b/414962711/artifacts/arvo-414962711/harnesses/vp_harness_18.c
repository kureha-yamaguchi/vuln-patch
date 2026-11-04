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
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    /* Preserve the reference harness byte->API mapping EXACTLY:
       the whole (data,size) buffer, NUL-terminated, length==size, is
       passed to JS_Eval as the script source. The PoC therefore still
       reaches JS_Eval -> ... -> JS_FreeRuntime unchanged. */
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

    /* First: anchor — drive the exact PoC bytes through global eval,
       the same way the reference harness does. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* NEW ROUTE: force a full collection cycle while the just-created
           WeakMap/Set/finalizer-backed objects are still enlisted on the
           weakref_list / gc_obj_list. This drives JS_RunGC ->
           JS_RunGCInternal -> gc_remove_weak_objects / gc_decref and the
           map/weakref finalizer path (js_map_finalizer -> list_del on
           s->weakref_header.link, H7) during normal execution rather than
           only at JS_FreeRuntime teardown — a different call order into the
           same list_del region. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);

        /* Run GC again after the top value is dropped so any now-dead
           weak container finalizers unlink via list_del here. */
        JS_RunGC(rt);
    } else {
        /* On exception, drop the exception value and still exercise the
           GC path so dead weak-containers are finalized through list_del. */
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        JS_FreeValue(ctx, val);
        JS_RunGC(rt);
    }

    /* NEW ROUTE: compile the SAME bytes as a MODULE (compile-only), then
       run it as a function. Module compilation + JS_EvalFunction reaches a
       distinct part of the eval region (module link/free, js_free_module_def
       at teardown), driving the same source text down a path the global-eval
       anchor never takes. The fuzzer owns the script, so WeakMap/Set/
       generator/async bodies in it exercise the same GC finalizers. */
    {
        JSValue mod = JS_Eval(ctx, (const char *)null_terminated_data, size,
                              "<mod>",
                              JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (!JS_IsException(mod)) {
            JSValue r = JS_EvalFunction(ctx, mod);
            if (JS_IsException(r)) {
                JSValue exc = JS_GetException(ctx);
                JS_FreeValue(ctx, exc);
            } else {
                js_std_loop(ctx);
            }
            JS_FreeValue(ctx, r);
            /* Collect with modules/weak containers still live-ish, so
               finalizers unlink during runtime, not only at teardown. */
            JS_RunGC(rt);
        } else {
            JSValue exc = JS_GetException(ctx);
            JS_FreeValue(ctx, exc);
            JS_FreeValue(ctx, mod);
        }
    }

    /* NEW API CALL not used by any accepted harness: carve an atom index
       from the trailing fuzz bytes and release a runtime-level atom
       reference. JS_FreeAtomRT is a listed uncovered region function
       (quickjs.c:3156) on the teardown path; exercising it directly varies
       the atom refcount/free state consulted during the GC passes. We only
       carve a small, bounded atom id so we touch an interned atom reference
       rather than fabricating an invalid one. */
    if (size >= 2) {
        /* Build a short identifier string from the first bytes and intern
           it, then drop the runtime atom reference via JS_FreeAtomRT. */
        char idbuf[8];
        int n = 0;
        for (size_t i = 0; i < size && n < 6; i++) {
            uint8_t c = data[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c == '_')) {
                idbuf[n++] = (char)c;
            }
        }
        if (n > 0) {
            idbuf[n] = 0;
            JSAtom a = JS_NewAtom(ctx, idbuf);
            if (a != JS_ATOM_NULL) {
                /* Release through the runtime-level API (distinct from the
                   context-level JS_FreeAtom used elsewhere). */
                JS_FreeAtomRT(rt, a);
            }
        }
    }

    free(null_terminated_data);

    /* Final teardown — same as reference, still reaches the anchored
       JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del path. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}