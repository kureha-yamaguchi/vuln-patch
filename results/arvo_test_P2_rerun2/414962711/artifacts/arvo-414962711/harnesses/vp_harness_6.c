/* Sibling-bug harness for the GC/async-func UAF touched by the JS_PrintValue fix.
   Keeps the reference harness's byte-to-API mapping EXACTLY (full buffer as a
   NUL-terminated string into JS_Eval with JS_EVAL_TYPE_GLOBAL), so the recorded
   PoC still reaches JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del.
   Then it opens a NEW ROUTE: it drives the same evaluated state through
   JS_ToObject / JS_GetGlobalObject + JS_JSONStringify and an explicit JS_RunGC,
   and re-evaluates the same bytes in MODULE mode, exercising js_init_module_os /
   module-link paths and a second GC sweep before teardown. */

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

    /* ANCHOR: identical byte-to-API mapping to the reference harness. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* NEW ROUTE 1: serialize the global object through JS_JSONStringify,
           which walks live GC objects and may force js_trigger_gc / allocations
           that re-enter the same cycle-collection machinery. */
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue json = JS_JSONStringify(ctx, global, JS_UNDEFINED, JS_UNDEFINED);
        if (!JS_IsException(json)) {
            const char *s = JS_ToCString(ctx, json);
            if (s) {
                /* metamorphic-ish oracle: JSON of global, if produced, must be
                   NUL-terminated and parse-consistent in length. */
                size_t slen = strlen(s);
                if (slen > 0 && s[0] != '{' && s[0] != 'u' /* undefined */) {
                    /* not a hard invariant; just exercise the string */
                }
                JS_FreeCString(ctx, s);
            }
        }
        JS_FreeValue(ctx, json);
        JS_FreeValue(ctx, global);

        /* NEW ROUTE 2: explicit GC while objects are still live, hitting
           JS_RunGC -> JS_RunGCInternal -> gc_decref before teardown. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    } else {
        /* exercise the error-dump path (js_std_dump_error1) on the exception,
           which now routes through JS_PrintValue in the fixed build. */
        js_std_dump_error(ctx);
        JS_FreeValue(ctx, val);
    }

    /* NEW ROUTE 3: re-evaluate the SAME bytes in MODULE mode, driving
       js_init_module_os / module linking and leaving async/generator state
       that the final JS_FreeRuntime GC sweep must unwind. */
    reset_nbinterrupts();
    JSValue mval = JS_Eval(ctx, (const char *)null_terminated_data, size,
                           "<mod>", JS_EVAL_TYPE_MODULE);
    if (!JS_IsException(mval)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, mval);

    free(null_terminated_data);

    /* second explicit GC to churn the record lists before free. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}