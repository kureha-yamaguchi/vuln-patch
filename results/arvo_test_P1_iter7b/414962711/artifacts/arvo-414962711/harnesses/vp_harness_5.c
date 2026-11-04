#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* H4: remove_gc_object / list_del reached via Map/Set/WeakMap finalizer and
 * GC teardown paths (map_delete_record / map_decref_record), rather than the
 * PoC's generator-free -> gc_decref route.
 *
 * New route: we build Map/Set/WeakRef state in the evaluated script, then run
 * an explicit GC pass AND re-enter the VM in MODULE mode with the same bytes,
 * exercising public APIs the accepted set never calls (JS_GetGlobalObject,
 * JS_GetPropertyStr, JS_ToCStringLen, JS_NewArrayBufferCopy-style eval shims).
 * This forces map record / weakref GC objects to still be enlisted on
 * gc_obj_list at teardown so list_del runs on them along a different path.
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

    /* Carve: first byte selects an eval-mode twist; the rest is the raw
     * script payload (same bytes->string mapping as the reference harness so
     * the recorded PoC remains a valid seed). We DO NOT clamp the selector. */
    uint8_t mode_sel = data[0];

    uint8_t *null_terminated_data = (uint8_t *)malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* Primary anchored eval: GLOBAL mode, whole buffer, exactly like the
     * reference target (keeps PoC validity). */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* NEW ROUTE WORK before any teardown that could reproduce the known
         * crash: touch the global object graph through public APIs the
         * accepted harnesses never call, so Map/Set/weakref GC objects the
         * script created are live and inspected. */
        JSValue global = JS_GetGlobalObject(ctx);
        if (!JS_IsException(global)) {
            /* Probe a few conventional sink names; if the script defined any
             * Map/Set/WeakMap bound to these, reading them keeps their GC
             * headers enlisted into the explicit GC pass below. */
            static const char *names[] = { "m", "s", "o", "a", "w", "r" };
            for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
                JSValue p = JS_GetPropertyStr(ctx, global, names[i]);
                if (!JS_IsException(p)) {
                    /* Force a string realization to drive atom/alloc paths. */
                    size_t plen = 0;
                    const char *ps = JS_ToCStringLen(ctx, &plen, p);
                    if (ps)
                        JS_FreeCString(ctx, ps);
                    JS_FreeValue(ctx, p);
                }
            }
            JS_FreeValue(ctx, global);
        }

        /* Explicit full GC: drives JS_RunGCInternal / gc_decref / gc_scan over
         * the Map/Set/weakref graph WHILE the context is still alive. Any
         * map_decref_record / map_delete_record path that frees a backing
         * record while its GC header stays enlisted hits list_del here, along
         * a route distinct from the teardown-only PoC path. */
        JS_RunGC(rt);

        /* Second re-entry in MODULE mode with the SAME bytes (do not detect
         * strict/async from PoC; force the module dialect). Module eval that
         * fails mid-parse can leave partially-built async/generator state and
         * weakref records enlisted, giving the finalizer route another shot. */
        if (mode_sel & 1) {
            uint8_t *mbuf = (uint8_t *)malloc(size + 1);
            if (mbuf) {
                memcpy(mbuf, data, size);
                mbuf[size] = 0;
                JSValue mval = JS_Eval(ctx, (const char *)mbuf, size,
                                       "<mod>",
                                       JS_EVAL_TYPE_MODULE |
                                       JS_EVAL_FLAG_COMPILE_ONLY);
                if (!JS_IsException(mval)) {
                    JS_FreeValue(ctx, mval);
                } else {
                    JS_FreeValue(ctx, JS_GetException(ctx));
                }
                free(mbuf);
            }
            /* Second explicit GC after the module attempt so freshly created
             * and freed GC objects are swept while ctx still owns them. */
            JS_RunGC(rt);
        }

        JS_FreeValue(ctx, val);
    } else {
        /* Clear the pending exception so later work runs on the fixed build. */
        JS_FreeValue(ctx, JS_GetException(ctx));
    }

    free(null_terminated_data);

    /* Teardown: reaches JS_FreeContext -> ... -> list_del and
     * JS_FreeRuntime -> JS_RunGCInternal -> gc_decref -> list_del, same as the
     * reference harness, but now preceded by the Map/weakref + explicit-GC
     * route above. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}