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

    /* Preserve the reference harness's byte-to-API mapping EXACTLY:
       NUL-terminate the raw bytes and feed (buf, size) to JS_Eval. */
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

    /* --- Anchor: identical to the reference harness --- */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* --- New route into the region ---
           Drive the live, already-parsed runtime state (which may now hold
           async/generator function states and GC objects still enlisted on
           rt->gc_obj_list) through an EXPLICIT GC cycle via the public
           JS_RunGC entry point. This reaches:
               JS_RunGC -> JS_RunGCInternal -> gc_decref -> ... -> list_del
           on a LIVE runtime (not teardown), a path no accepted harness
           takes. If the generator/async free path left a stale-but-enlisted
           GC header, the UAF surfaces here, at a different entry path into
           the same touched code. */
        JS_RunGC(rt);

        /* Second pass: re-feed the SAME bytes through a different evaluation
           mode (module) so the fuzzer's mutations explore the module/async
           path too. This can enqueue async/generator states that are then
           collected by the teardown GC below along a differently-ordered
           object graph. */
        {
            uint8_t *mod = malloc(size + 1);
            if (mod) {
                memcpy(mod, data, size);
                mod[size] = 0;
                JSValue mval = JS_Eval(ctx, (const char *)mod, size,
                                       "<mod>",
                                       JS_EVAL_TYPE_MODULE |
                                       JS_EVAL_FLAG_COMPILE_ONLY);
                if (!JS_IsException(mval)) {
                    JSValue rv = JS_EvalFunction(ctx, mval);
                    if (!JS_IsException(rv)) {
                        js_std_loop(ctx);
                        JS_FreeValue(ctx, rv);
                    } else {
                        JS_FreeValue(ctx, rv);
                    }
                } else {
                    JS_FreeValue(ctx, mval);
                }
                free(mod);
            }
        }

        /* Force another collection after the module pass, again via the
           public JS_RunGC entry, so freed generator state that remained
           enlisted is swept while the runtime is still live. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(null_terminated_data);

    /* Standard teardown: still exercises the original
       JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del path. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}