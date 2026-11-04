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

    /* Keep the reference harness's exact byte-to-API mapping for the PoC:
       NUL-terminate, length == size, same source name family. */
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

    /* ---- Anchor: same global eval as the reference harness ---- */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    /* ---- New route A: force a full GC pass (JS_RunGC -> JS_RunGCInternal
       -> gc_decref -> list_del) while generator/async-function GC objects
       created above may still be live, before teardown. This drives the
       gc_decref/list_del region through the public JS_RunGC entry rather
       than only via JS_FreeRuntime. ---- */
    JS_RunGC(rt);

    /* ---- New route B: re-evaluate the SAME bytes as a MODULE, which
       parses async/generator function definitions along a different code
       path than global eval. Module top-level await / generator state
       feeds different GC objects onto gc_obj_list before teardown. ---- */
    JSValue mval = JS_Eval(ctx, (const char *)null_terminated_data, size,
                           "<mod>", JS_EVAL_TYPE_MODULE);
    if (!JS_IsException(mval)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, mval);

    /* Run GC again after module parse so any detached async_func state
       header left on gc_obj_list is visited by gc_decref/list_del. */
    JS_RunGC(rt);

    free(null_terminated_data);

    /* ---- Teardown: JS_FreeRuntime runs JS_RunGCInternal(FALSE) one more
       time, the original crash frame. On the fixed build this completes
       and the whole harness has explored the module + JS_RunGC routes. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}