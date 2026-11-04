#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* H7: js_map_finalizer — reach list_del(&s->weakref_header.link) along the
 * WeakMap/WeakSet dialect, driven by an explicit JS_RunGC pass (route-in
 * JS_RunGC -> JS_RunGCInternal(TRUE) -> gc_remove_weak_objects) that prior
 * harnesses in this set do not take as the anchor, before teardown. */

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

    /* Fixed scaffold that forces the WeakMap/WeakSet branch so the library
     * allocates JSMapState objects with is_weak set. The fuzz bytes become the
     * body executed inside a generator/async-ish context, giving mutations a
     * way to drive the weak-ref enlistment / teardown ordering. The scaffold's
     * weak containers reference live object keys that are later dropped, so
     * gc_remove_weak_objects / js_map_finalizer must run list_del on the
     * weakref headers. */
    static const char prologue[] =
        "var __wm = new WeakMap();\n"
        "var __ws = new WeakSet();\n"
        "var __k = {};\n"
        "try { __wm.set(__k, {v:1}); __ws.add(__k); } catch(e) {}\n"
        "try { (function*(){ with({w:__wm}){ for(let i in {a:1,b:2}){\n";
    static const char epilogue[] =
        "\n} } }); } catch(e) {}\n"
        "try { __wm.set({}, {}); __ws.add({}); } catch(e) {}\n"
        "__k = null;\n";

    size_t plen = sizeof(prologue) - 1;
    size_t elen = sizeof(epilogue) - 1;
    size_t total = plen + size + elen;

    char *script = (char *)malloc(total + 1);
    if (!script) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(script, prologue, plen);
    memcpy(script + plen, data, size);          /* fuzz bytes verbatim */
    memcpy(script + plen + size, epilogue, elen);
    script[total] = 0;

    reset_nbinterrupts();

    JSValue val = JS_Eval(ctx, script, total, "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        /* Force a full GC with weak-object removal BEFORE teardown. This is
         * the new route: gc_remove_weak_objects drives map weakref list_del
         * at a point distinct from the plain JS_FreeRuntime teardown that the
         * reference harness exercises. Dropped weak keys make the finalizer /
         * weak-object pass walk the enlisted weakref headers. */
        JS_RunGC(rt);
        /* Run again so re-entrant free / already-unlinked headers are
         * revisited by a second weak-object pass. */
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
    }

    free(script);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}