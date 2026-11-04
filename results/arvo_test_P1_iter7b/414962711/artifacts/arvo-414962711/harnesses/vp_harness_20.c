#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H8: js_free_module_def
 *
 * Route: evaluate the fuzzed bytes as an ES module (JS_EVAL_TYPE_MODULE) so
 * JSModuleDef objects are created and remain enlisted on the runtime module
 * list. Teardown (JS_FreeContext -> js_free_modules -> js_free_module_def)
 * then reaches list_del(&m->link). The generator/async free path can leave a
 * stale enlisted header, and the module teardown path is a parallel site that
 * makes the same "node is still a valid list member" assumption.
 *
 * We drive the same (data,size) bytes through the module eval path (a call the
 * reference harness never makes) BEFORE the teardown that reaches the region,
 * so on the fixed build the whole harness runs and the fuzzer explores module
 * mode from here.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    /* Enable the module loader so import statements inside the module source
       can create further JSModuleDef entries enlisted on the runtime list. */
    js_std_set_module_loader_func(rt, NULL, js_module_loader, NULL);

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

    /* Carve one control byte from the tail to toggle eval flags without
       clamping the main source bytes. The source itself is the whole buffer. */
    int eval_flags = JS_EVAL_TYPE_MODULE;
    if ((data[size - 1] & 1))
        eval_flags |= JS_EVAL_FLAG_COMPILE_ONLY;

    /* Module eval: on success the compiled module function object may be run,
       which drives generator/async init paths; either way JSModuleDef objects
       are enlisted and torn down later via js_free_module_def -> list_del. */
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<module>", eval_flags);
    free(buf);

    if (!JS_IsException(val)) {
        if (eval_flags & JS_EVAL_FLAG_COMPILE_ONLY) {
            /* Explicitly run the compiled module so its backing state is
               created (and later freed) inside the runtime. */
            val = JS_EvalFunction(ctx, val);
            if (!JS_IsException(val)) {
                js_std_loop(ctx);
                JS_FreeValue(ctx, val);
            } else {
                JS_FreeValue(ctx, val);
            }
        } else {
            js_std_loop(ctx);
            JS_FreeValue(ctx, val);
        }
    } else {
        JS_FreeValue(ctx, val);
    }

    /* Teardown: JS_FreeContext walks js_free_modules -> js_free_module_def,
       which ends in list_del(&m->link) -- the targeted region site. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}