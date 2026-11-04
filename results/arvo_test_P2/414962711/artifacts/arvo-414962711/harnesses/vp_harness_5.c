#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* New route into the GC / free-runtime region:
 *   - compile the fuzzed bytes as a MODULE (JS_EVAL_FLAG_COMPILE_ONLY),
 *     driving js_inner_module_linking and the async/generator object
 *     lifecycle along a path the generic eval harness does not take;
 *   - serialize the compiled function to bytecode (JS_WriteObject) and
 *     read it back (JS_ReadObject -> JS_ReadModule / JS_ReadFunctionTag /
 *     JS_ReadFunctionBytecode), none of which existing harnesses reach;
 *   - run the module and spin the job loop so async/generator frames are
 *     allocated/freed;
 *   - force an explicit GC and then tear down, reaching gc_decref / list_del
 *     through a different entry path than JS_Eval-global.
 */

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

    /* Route 1: compile as a module, do not run yet. */
    JSValue compiled = JS_Eval(ctx, (const char *)buf, size, "<module>",
                               JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);

    if (!JS_IsException(compiled)) {
        /* Route 2: bytecode serialization round-trip through the reader,
         * which exercises JS_ReadModule / JS_ReadFunctionTag /
         * JS_ReadFunctionBytecode and allocates matching GC objects. */
        size_t bc_len = 0;
        uint8_t *bc = JS_WriteObject(ctx, &bc_len, compiled,
                                     JS_WRITE_OBJ_BYTECODE);
        if (bc) {
            JSValue reread = JS_ReadObject(ctx, bc, bc_len,
                                           JS_READ_OBJ_BYTECODE);
            if (!JS_IsException(reread)) {
                /* Evaluate the re-read module function; this drives the
                 * async/generator allocation path on freshly deserialized
                 * bytecode. */
                JSValue r = JS_EvalFunction(ctx, reread);
                if (JS_IsException(r)) {
                    js_std_dump_error(ctx);
                } else {
                    JS_FreeValue(ctx, r);
                }
            } else {
                JS_FreeValue(ctx, reread);
            }
            js_free(ctx, bc);
        }

        /* Route 3: run the originally compiled module function so that
         * generator / async-function objects get created and queued. */
        JSValue run = JS_EvalFunction(ctx, compiled);
        if (JS_IsException(run)) {
            js_std_dump_error(ctx);
        } else {
            js_std_loop(ctx);
            JS_FreeValue(ctx, run);
        }
    } else {
        js_std_dump_error(ctx);
        JS_FreeValue(ctx, compiled);
    }

    free(buf);

    /* Also feed the same bytes through a plain global eval to keep the PoC's
     * generator/async lifecycle reachable as the anchor. */
    uint8_t *buf2 = malloc(size + 1);
    if (buf2) {
        memcpy(buf2, data, size);
        buf2[size] = 0;
        reset_nbinterrupts();
        JSValue g = JS_Eval(ctx, (const char *)buf2, size, "<none>",
                            JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(g)) {
            js_std_loop(ctx);
            JS_FreeValue(ctx, g);
        } else {
            JS_FreeValue(ctx, g);
        }
        free(buf2);
    }

    /* Force a collection cycle before teardown so gc_decref / list_del run
     * over the live object graph (not only during final free). */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}