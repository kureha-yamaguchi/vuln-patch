#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* H9: JS_FreeContext — context-free path into list_del.
 *
 * Root cause under test: GC tear-down (gc_decref/JS_RunGCInternal) and the
 * map/weakref free paths (map_delete_record / map_decref_record -> list_del)
 * assume every enlisted GC/weakref/Map-record node is a valid, live list
 * member.  The async/generator free path can leave a freed-but-enlisted node.
 *
 * New route vs. the accepted set:
 *   - interleave explicit JS_RunGC() with eval (forces gc_decref/gc_scan to
 *     walk gc_obj_list while generator/async state may still be in flight),
 *   - create a SECOND context, eval the same bytes there (Map/Set/WeakMap
 *     objects that drive map_delete_record / map_decref_record -> list_del),
 *   - tear down with JS_FreeContext FIRST, before JS_FreeRuntime, and in the
 *     reverse creation order, to vary the teardown ordering the fix saw.
 *
 * The main-input bytes-to-API mapping is identical to the reference harness
 * (NUL-terminated copy, length = size, JS_EVAL_TYPE_GLOBAL), so the recorded
 * PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;

    JSContext *ctx1 = JS_NewContext(rt);
    JSContext *ctx2 = JS_NewContext(rt);
    if (!ctx1 || !ctx2) {
        if (ctx1) JS_FreeContext(ctx1);
        if (ctx2) JS_FreeContext(ctx2);
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx1);
    test_one_input_init(rt, ctx2);

    uint8_t *buf = (uint8_t *)malloc(size + 1);
    if (!buf) {
        JS_FreeContext(ctx2);
        JS_FreeContext(ctx1);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    reset_nbinterrupts();

    /* First context: evaluate, run pending jobs (drains promise/async/
       generator job queue), then force a GC that walks gc_obj_list while
       freshly-created async/generator state may still be enlisted. */
    JSValue v1 = JS_Eval(ctx1, (const char *)buf, size, "<ctx1>",
                         JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(v1)) {
        js_std_loop(ctx1);
        JS_FreeValue(ctx1, v1);
    }

    /* Explicit GC between evals: drives gc_decref -> gc_scan -> gc_free_cycles
       (and any map/weakref decref paths) over whatever the eval left on
       gc_obj_list / weakref_list, independent of final teardown ordering. */
    JS_RunGC(rt);

    /* Second context, same bytes: a fresh realm's Map/Set/WeakMap/WeakSet and
       generator objects give map_delete_record / map_decref_record and the
       weakref finalizers independent nodes to tear down. */
    reset_nbinterrupts();
    JSValue v2 = JS_Eval(ctx2, (const char *)buf, size, "<ctx2>",
                         JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(v2)) {
        js_std_loop(ctx2);
        JS_FreeValue(ctx2, v2);
    }

    free(buf);

    /* Run GC once more so the collector re-walks both realms' objects before
       any context teardown unlinks them. */
    JS_RunGC(rt);

    /* Context-free path FIRST, reverse creation order, before JS_FreeRuntime.
       JS_FreeContext -> js_free_modules / free_object / map_delete_record ->
       list_del.  This ordering differs from the reference harness (which frees
       a single context) and exercises the two-context teardown the fix may not
       have hardened. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx2);
    JS_FreeContext(ctx1);

    /* Final runtime teardown: JS_FreeRuntime -> JS_RunGCInternal -> gc_decref
       -> list_del over any remaining enlisted nodes. */
    JS_FreeRuntime(rt);
    return 0;
}