#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H2: gc_scan_incref_child.
 *
 * Route: drive the PoC bytes through JS_Eval exactly as the reference
 * harness does, but FIRST seed the runtime with Map/WeakMap/Set state so
 * that the mid-life explicit garbage collection pass (JS_RunGC ->
 * JS_RunGCInternal -> gc_decref -> gc_scan -> gc_scan_incref_child) visits
 * resurrected (ref_count resurrected to 1) cycle members and weakref/map
 * records.  This reaches the gc_scan/list_del region through JS_RunGC
 * called WHILE the context is still alive, rather than only through
 * JS_FreeRuntime teardown, and brings the map_delete_record /
 * map_decref_record list_del siblings into play.
 */

static int initialized = 0;

/* A small prologue that builds Map/Set/WeakMap cycles so the collector has
 * live, interlinked GC headers and weakref/map records to walk in gc_scan.
 * This runs before the fuzzed PoC bytes so the PoC's generator/async free
 * happens with these structures already enlisted. */
static const char *PROLOGUE =
    "var __gcm = new Map();"
    "var __gcs = new Set();"
    "var __gcw = new WeakMap();"
    "var __a = {}; var __b = {};"
    "__a.self = __a; __b.peer = __a; __a.peer = __b;"       /* object cycle */
    "__gcm.set(__a, __b); __gcm.set(__b, __a);"             /* map cycle */
    "__gcs.add(__a); __gcs.add(__b);"
    "__gcw.set(__a, __b); __gcw.set(__b, __a);"             /* weak cycle */
    "var __arr = [__a, __b, __gcm, __gcs, __gcw];"
    "__a.arr = __arr; __b.arr = __arr;";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();

    /* 1) Seed interlinked Map/Set/WeakMap + object cycles so the GC has
     *    resurrectable nodes and map/weakref records to walk. */
    JSValue pv = JS_Eval(ctx, PROLOGUE, strlen(PROLOGUE),
                         "<prologue>", JS_EVAL_TYPE_GLOBAL);
    JS_FreeValue(ctx, pv);

    /* 2) Force a full collection pass NOW, while everything is still live
     *    and reachable from globals: this drives gc_decref -> gc_scan ->
     *    gc_scan_incref_child over the seeded graph. */
    JS_RunGC(rt);

    /* 3) Feed the fuzzed PoC bytes to JS_Eval with the SAME byte-to-API
     *    mapping as the reference harness: NUL-terminated copy, length is
     *    size (the terminator does not count, like strlen). */
    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* 4) After the generator/async free performed by the PoC, run the
     *    collector AGAIN while the context is still alive.  Any freed-but-
     *    enlisted generator/async header, or any Map/weakref record left
     *    stale by that free, is now walked by gc_scan/gc_scan_incref_child
     *    and by the map_delete_record/map_decref_record list_del paths --
     *    a route into list_del distinct from the JS_FreeRuntime teardown. */
    JS_RunGC(rt);

    /* 5) Normal teardown. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    (void)initialized;
    return 0;
}