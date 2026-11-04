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

    /* Route 1: parse the same bytes as a MODULE. Module top-level is an
       async-function-like path; async_func_init / generator state objects
       get created here through a front-end state the global-eval harnesses
       never drive. JS_EVAL_FLAG_COMPILE_ONLY first so bytecode objects are
       built and registered on gc_obj_list without executing, then a GC
       pass is forced to walk them while they may still be half-wired. */
    JSValue mod = JS_Eval(ctx, (const char *)buf, size, "<mod>",
                          JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(mod)) {
        /* Force a GC cycle on freshly compiled (not yet run) module/
           generator objects: this exercises gc_decref/gc_scan/gc_free_cycles
           over the exact object population the crash walks at teardown. */
        JS_RunGC(rt);
        JS_FreeValue(ctx, mod);
    }

    /* Drain any enqueued jobs (promise/async reactions) which, in the
       vulnerable build, can leave async-function state objects with freed
       backing on the gc list. */
    js_std_loop(ctx);

    /* Another GC pass after job draining, before teardown GC. */
    JS_RunGC(rt);

    /* Route 2: now execute the same bytes as a GLOBAL script in the same
       runtime, so a generator/async call can run (js_generator_function_call
       -> async_func_init path) and populate the GC lists with executed
       state, then interleave another GC before teardown. */
    reset_nbinterrupts();
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
    }

    free(buf);

    /* Final teardown: JS_FreeRuntime -> JS_RunGCInternal -> gc_decref ->
       list_del, the anchored crash site, now reached after the module +
       interleaved-GC route above has run on the fixed build. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}