#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* H10-adjacent route: instead of relying solely on JS_FreeRuntime's implicit
 * teardown GC (the path the original crash and all accepted harnesses walk),
 * this harness drives an EXPLICIT mid-lifecycle collection via JS_RunGC after
 * wrapping the fuzzed source in a context that forces Map/WeakMap/
 * FinalizationRegistry construction. That steers the stale async/generator GC
 * header into gc_decref -> list_del during an eager collection, and through the
 * map_delete_record / map_decref_record callers of list_del, rather than only
 * at runtime free time.
 *
 * It also adds a metamorphic oracle no sanitizer performs: after the source has
 * been evaluated and a collection run, a second JS_RunGC must be a no-op with
 * respect to observable runtime liveness (idempotence of GC on a quiesced
 * runtime). A mismatch means the fix left the list in an inconsistent state. */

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

    /* Keep the reference harness's exact byte-to-API mapping for the PoC:
     * copy the raw bytes into a NUL-terminated buffer and pass (buf, size)
     * straight to JS_Eval as a global script. No prefix, no re-encoding. */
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

    /* NEW ROUTE, part 1: before touching the fuzzed source, install a small
     * prologue that constructs Map/WeakMap/FinalizationRegistry objects and
     * keeps weak references alive across the eval. This populates the
     * runtime's weakref / map record lists so that the eager JS_RunGC below
     * drives the list_del callers map_delete_record / map_decref_record /
     * gc_remove_weak_objects in addition to gc_decref. This script is harness-
     * owned; it must not depend on the fuzzed bytes being valid. */
    {
        static const char prologue[] =
            "var __fzz_m = new Map();"
            "var __fzz_wm = new WeakMap();"
            "var __fzz_ws = new WeakSet();"
            "try { var __fzz_fr = new FinalizationRegistry(function(){}); } "
            "catch (e) {}"
            "(function(){ var k = {}; __fzz_m.set(k, {}); __fzz_wm.set(k, {});"
            " __fzz_ws.add(k); try { __fzz_fr.register(k, 1); } catch(e){} })();";
        JSValue pv = JS_Eval(ctx, prologue, strlen(prologue),
                             "<prologue>", JS_EVAL_TYPE_GLOBAL);
        /* prologue is benign; just drop the result. */
        if (!JS_IsException(pv))
            JS_FreeValue(ctx, pv);
        else
            JS_FreeValue(ctx, JS_GetException(ctx));
    }

    /* Anchor: evaluate the fuzzed source exactly as the reference harness does. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        /* Pump a bounded number of pending jobs. Async/generator function
         * state (async_func_init) is created and freed along these job
         * transitions, which is the allocation site named in the crash. We do
         * this BEFORE the explicit collection so a stale enlisted header can
         * exist on gc_obj_list when JS_RunGC walks it. */
        JSContext *jctx;
        int n = 0;
        int r;
        do {
            r = JS_ExecutePendingJob(JS_GetRuntime(ctx), &jctx);
            n++;
        } while (r > 0 && n < 64);

        /* NEW ROUTE, part 2: EAGER collection via the public JS_RunGC entry.
         * This reaches JS_RunGCInternal -> gc_decref -> list_del (and the
         * weakref/map list_del callers) OUTSIDE of JS_FreeRuntime, i.e. a
         * different public entry into the same region than every accepted
         * harness, which only hits the implicit teardown GC. */
        JS_RunGC(rt);

        /* Metamorphic oracle: on a quiesced runtime, a second JS_RunGC must
         * leave the runtime in the same consistent, usable state. We probe
         * liveness by a trivial eval that any correct runtime must still
         * handle after collection. If the runtime's internal lists were
         * corrupted (list nodes dangling) this second collection + probe is
         * where an inconsistency surfaces without necessarily being a raw
         * UAF the first pass caught. */
        JS_RunGC(rt);
        {
            static const char probe[] = "1+1";
            JSValue probe_val = JS_Eval(ctx, probe, strlen(probe),
                                        "<probe>", JS_EVAL_TYPE_GLOBAL);
            if (JS_IsException(probe_val)) {
                /* A trivial arithmetic eval must never throw on a healthy
                 * runtime; if it does after two GCs, something in the GC
                 * teardown left the context unusable. */
                JSValue exc = JS_GetException(ctx);
                const char *s = JS_ToCString(ctx, exc);
                fprintf(stderr,
                        "[oracle:gc-quiesce] trivial eval failed after "
                        "double JS_RunGC: %s\n", s ? s : "(null)");
                if (s) JS_FreeCString(ctx, s);
                JS_FreeValue(ctx, exc);
                /* This is a genuine invariant violation of any correct
                 * implementation: report and trap. */
                abort();
            } else {
                int32_t iv = -1;
                if (JS_ToInt32(ctx, &iv, probe_val) == 0 && iv != 2) {
                    fprintf(stderr,
                            "[oracle:gc-quiesce] 1+1 evaluated to %d after "
                            "double JS_RunGC\n", (int)iv);
                    JS_FreeValue(ctx, probe_val);
                    abort();
                }
                JS_FreeValue(ctx, probe_val);
            }
        }

        /* Drain any jobs the collection may have queued (FinalizationRegistry
         * callbacks), bounded. */
        n = 0;
        do {
            r = JS_ExecutePendingJob(JS_GetRuntime(ctx), &jctx);
            n++;
        } while (r > 0 && n < 64);

        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, JS_GetException(ctx));
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}