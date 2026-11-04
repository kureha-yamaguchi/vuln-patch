#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H7: js_map_finalizer / weakref teardown route.
 *
 * Root cause: GC teardown (JS_FreeRuntime -> JS_RunGCInternal -> gc_decref ->
 * list_del) assumes every enlisted header is a valid, still-linked list node.
 * js_map_finalizer makes the SAME assumption on s->weakref_header.link when
 * s->is_weak: it does list_del(&s->weakref_header.link) during teardown,
 * trusting the weakref header is still correctly enlisted on rt->weakref_list.
 *
 * Route: wrap the fuzzed PoC script in a harness that first constructs and
 * drops WeakMap / WeakSet instances holding freshly-created objects as keys,
 * so the weakref headers are enlisted; then evals the fuzzed bytes (the PoC
 * mapping is preserved verbatim), then runs the std loop and tears everything
 * down so js_map_finalizer and the weakref delete paths run against whatever
 * GC state the fuzzed script left behind.
 *
 * We deliberately keep the fuzzed bytes flowing into JS_Eval exactly as the
 * reference harness does (same (char*)buf, same length, same flags, no prefix
 * consumed) so the recorded PoC remains a valid seed that reaches the GC
 * teardown region.
 */

static int initialized;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    reset_nbinterrupts();

    /* 1) Prime the weakref / Map-Set teardown route BEFORE touching the
     * fuzzed script. This enlists weakref headers (js_map_finalizer's
     * s->weakref_header.link and the weakref_list nodes) so that the GC
     * teardown walks them. This is a fixed, project-API-driven preamble
     * (JS_Eval on a constant bootstrap), not a re-encoding of the PoC. */
    {
        static const char *bootstrap =
            "var __wm = new WeakMap();\n"
            "var __ws = new WeakSet();\n"
            "var __k1 = {}, __k2 = {}, __k3 = {};\n"
            "__wm.set(__k1, {});\n"
            "__wm.set(__k2, __k1);\n"
            "__ws.add(__k2);\n"
            "__ws.add(__k3);\n"
            /* create a cycle so GC cycle collection runs through weak maps */
            "__k1.self = __k1;\n"
            "__k2.other = __k1;\n"
            "var __fr = new FinalizationRegistry(function(h){});\n"
            "__fr.register(__k3, 42);\n"
            /* drop strong refs to the keys so the weakrefs become reclaimable */
            "__k1 = null; __k2 = null; __k3 = null;\n";
        JSValue b = JS_Eval(ctx, bootstrap, strlen(bootstrap),
                            "<bootstrap>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(b))
            JS_FreeValue(ctx, b);
        else
            JS_FreeValue(ctx, b);
    }

    /* 2) Feed the fuzzed bytes to the API EXACTLY as the reference harness.
     * The fuzzed script can mutate/drop/re-link the weak collections created
     * above, poking the same GC state the recorded PoC exercises. */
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
    } else {
        JS_FreeValue(ctx, val);
    }

    /* 3) Force an explicit GC cycle while the runtime is still live. This
     * drives JS_RunGC -> JS_RunGCInternal -> gc_remove_weak_objects and the
     * weakref delete paths (map_delete_weakrefs / weakref_delete_weakref)
     * against whatever state the fuzzed script produced, independent of the
     * final JS_FreeRuntime teardown. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    /* Final teardown: js_map_finalizer runs here for any surviving weak
     * collections, doing list_del(&s->weakref_header.link). */
    JS_FreeRuntime(rt);

    (void)initialized;
    return 0;
}