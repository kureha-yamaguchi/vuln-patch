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

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
       full (data,size) as the eval buffer, NUL-terminated, GLOBAL mode. */
    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        /* Drive any pending async/generator jobs so that async_func_init /
           js_generator_function_call storage is allocated and torn down
           while its GC header is still (potentially) enlisted. */
        js_std_loop(ctx);

        /* NEW ROUTE into the region: explicitly run the GC through the
           public JS_RunGC entry point (not JS_FreeRuntime). This reaches
           JS_RunGCInternal -> gc_decref -> list_del while the runtime is
           still live, so a freed-but-enlisted generator/async GC header
           is walked by gc_decref along a path the teardown route does not
           take. Run it twice to re-enter the walk after any objects moved
           between gc_obj_list and tmp_obj_list. */
        JS_RunGC(rt);

        /* Pump the job queue again: resolving async/generator jobs after a
           GC pass can re-enlist or free state that the next GC walks. */
        js_std_loop(ctx);
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}