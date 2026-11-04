#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H10-adjacent route: instead of spawning real agent/worker threads
 * (which crash the harness itself in asan_thread_start), we open a new
 * route into the GC/list_del teardown region by enlisting the os/std
 * module's timer and signal/rw handler nodes (freed via free_timer /
 * free_rw_handler -> list_del) and by forcing an explicit mid-life
 * JS_RunGC on live async/generator state before the final teardown.
 *
 * This drives list_del via a different caller chain than the accepted
 * harnesses (which reach it only through the final JS_FreeRuntime/
 * JS_FreeContext teardown), and uses js_std_add_helpers / js_init_module_*
 * / JS_SetModuleLoaderFunc / js_module_loader — public entry points not
 * called by the existing set.
 */

static int g_inited = 0;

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

    /* Base fuzz-target init so the recorded PoC remains a valid seed. */
    test_one_input_init(rt, ctx);

    /* --- NEW ROUTE: wire up the std/os module machinery so that timer and
     * rw/signal handler GC/list nodes can be created by the script and later
     * torn down through list_del (free_timer / free_rw_handler / free_sh). */
    JS_SetModuleLoaderFunc(rt, NULL, js_module_loader, NULL);
    js_std_add_helpers(ctx, 0, NULL);
    js_init_module_std(ctx, "std");
    js_init_module_os(ctx, "os");

    /* Carve a NUL-terminated script buffer the same way the reference
     * harness does (no re-encoding, no length prefix): the whole input is
     * the script source. */
    uint8_t *buf = (uint8_t *)malloc(size + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    reset_nbinterrupts();

    /* First carved control byte selects the eval dialect so the fuzzer can
     * start inside module mode (which enlists module defs torn down through
     * list_del) as well as the global dialect the PoC uses. We still pass the
     * same (source, length) construction, so the PoC seed matches. */
    int eval_flags = JS_EVAL_TYPE_GLOBAL;
    if ((data[0] & 0x1) && size > 1) {
        eval_flags = JS_EVAL_TYPE_MODULE;
    }

    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>", eval_flags);
    free(buf);

    if (!JS_IsException(val)) {
        /* Pump pending jobs / timers so async & generator function states are
         * created, advanced and (partially) freed via async_func_init on the
         * generator call path — the allocation site named in the crash. */
        js_std_loop(ctx);

        /* --- The divergent step: force an explicit garbage collection while
         * the runtime is still fully live. This drives gc_decref -> list_del
         * over gc_obj_list at a point the accepted harnesses never trigger
         * (they only ever reach list_del through final teardown). If an
         * async/generator state freed its backing object while leaving a GC
         * header enlisted, this mid-life collection reaches the stale node
         * along a path the fix may not have hardened. */
        JS_RunGC(rt);

        JS_FreeValue(ctx, val);

        /* Second collection after releasing the eval result: any header that
         * became zero-refcount now is decref'd/unlinked here rather than at
         * teardown, giving a distinct innermost-frame call order. */
        JS_RunGC(rt);
    } else {
        JS_FreeValue(ctx, val);
    }

    /* Teardown: js_std_free_handlers walks the os module's timer / rw-handler
     * / signal-handler lists and frees each node via list_del (free_timer,
     * free_rw_handler, free_sh) — the parallel list_del callers in the
     * region's 'not yet exercised' set. This runs BEFORE the final runtime
     * GC teardown, so it is a fresh route into list_del. */
    js_std_free_handlers(rt);

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    g_inited = 1;
    (void)g_inited;
    return 0;
}