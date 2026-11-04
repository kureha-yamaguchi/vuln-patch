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

    /* NEW ROUTE 1: compile-only in module mode. This drives the same bytes
       through the module linking / async-closure setup path that the global
       eval harness never exercises, while deferring execution. */
    JSValue cmod = JS_Eval(ctx, (const char *)buf, size, "<mod>",
                           JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(cmod)) {
        /* Run it; module execution may create async/generator GC cycles
           just like the global path, but reached via module instantiation. */
        JSValue ev = JS_EvalFunction(ctx, cmod);
        if (JS_IsException(ev)) {
            /* NEW ROUTE 2: public dump path -> js_std_dump_error1 */
            js_std_dump_error(ctx);
        } else {
            js_std_loop(ctx);
            JS_FreeValue(ctx, ev);
        }
    } else {
        JS_FreeValue(ctx, cmod);

        /* Fall back to global eval so the recorded PoC (shaped for the
           reference harness) still reaches the anchored path. */
        reset_nbinterrupts();
        JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                              JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(val)) {
            /* NEW ROUTE 3: serialize the result object, exercising
               JS_JSONStringify over the produced value graph before loop/GC. */
            JSValue js = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
            if (!JS_IsException(js)) {
                const char *s = JS_ToCString(ctx, js);
                if (s)
                    JS_FreeCString(ctx, s);
            }
            JS_FreeValue(ctx, js);

            js_std_loop(ctx);
            JS_FreeValue(ctx, val);
        } else {
            js_std_dump_error(ctx);
        }
    }

    free(buf);

    /* Force a GC pass before teardown so cycle collection runs through
       JS_RunGCInternal -> gc_decref -> list_del on a state built by the
       module route, not only during final free. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}