/* Copyright 2020 Google Inc.
   Licensed under the Apache License, Version 2.0 (the "License"); */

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

    /* Preserve the reference harness's exact byte-to-API mapping:
       NUL-terminate the whole buffer and pass (ptr, size) to JS_Eval
       as a GLOBAL eval, no length prefix, no re-encoding. This keeps
       the recorded PoC a valid seed. */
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

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Drive the parsed/executed state deeper: run the event loop so
           pending jobs (async/generator function continuations) are
           processed, matching the original crash's async_func path. */
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        /* Exercise the error dumping path touched by the fix
           (js_std_dump_error1 / JS_PrintValue region). */
        js_std_dump_error(ctx);
    }

    free(null_terminated_data);

    /* EXPLORE: force an explicit GC cycle before teardown. This drives
       JS_RunGC -> JS_RunGCInternal -> gc_decref -> list_del while the
       context is still alive, a different route into the crash region
       than the teardown-only path the reference harness takes. Any
       dangling GC-object links left by async/generator cleanup will be
       walked here as well as at JS_FreeRuntime. */
    JS_RunGC(rt);

    /* Re-run the loop in case the GC queued finalization jobs. */
    js_std_loop(ctx);

    /* Second GC after the loop to re-walk the gc_obj_list. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}