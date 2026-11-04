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

    /* Anchor: evaluate the PoC bytes exactly as the reference harness does. */
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);
    free(buf);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* NEW ROUTE: drive the evaluated value and other live object graphs
           through the std.__printObject / print path added by the fix, which
           calls JS_PrintValue over arbitrary (non-string) object graphs.
           This exercises the printing region before teardown GC runs. */
        JSValue global = JS_GetGlobalObject(ctx);

        /* Pull std from the global so we can call std.__printObject(value). */
        JSValue std_obj = JS_GetPropertyStr(ctx, global, "std");
        if (!JS_IsException(std_obj) && !JS_IsUndefined(std_obj)) {
            JSValue fn = JS_GetPropertyStr(ctx, std_obj, "__printObject");
            if (JS_IsFunction(ctx, fn)) {
                /* Print the top-level eval result. */
                JSValueConst args1[1] = { val };
                JSValue r1 = JS_Call(ctx, fn, std_obj, 1, args1);
                JS_FreeValue(ctx, r1);

                /* Print the global object graph itself. */
                JSValueConst args2[1] = { global };
                JSValue r2 = JS_Call(ctx, fn, std_obj, 1, args2);
                JS_FreeValue(ctx, r2);

                /* Print the std object. */
                JSValueConst args3[1] = { std_obj };
                JSValue r3 = JS_Call(ctx, fn, std_obj, 1, args3);
                JS_FreeValue(ctx, r3);
            }
            JS_FreeValue(ctx, fn);
        }
        JS_FreeValue(ctx, std_obj);

        /* Also drive the rewritten js_print (console-style) over the value,
           which routes non-strings through JS_PrintValue as well. */
        JSValue print_fn = JS_GetPropertyStr(ctx, global, "print");
        if (JS_IsFunction(ctx, print_fn)) {
            JSValueConst pargs[2] = { global, val };
            JSValue pr = JS_Call(ctx, print_fn, JS_UNDEFINED, 2, pargs);
            JS_FreeValue(ctx, pr);
        }
        JS_FreeValue(ctx, print_fn);

        JS_FreeValue(ctx, global);
        JS_FreeValue(ctx, val);
    } else {
        /* Exercise the rewritten dump-error path which now funnels through
           JS_PrintValue for the exception object. */
        js_std_dump_error(ctx);
        JS_FreeValue(ctx, val);
    }

    /* Teardown runs GC (gc_decref / list_del / JS_FreeRuntime). */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}