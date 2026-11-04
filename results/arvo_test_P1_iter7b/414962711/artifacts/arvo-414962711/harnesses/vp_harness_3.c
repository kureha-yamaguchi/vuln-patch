#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

/* H3: gc_decref_child — reach list_del via mark_children(rt,p,gc_decref_child)
 * during an explicit GC pass (JS_RunGC) over a LIVE generator/async object
 * graph, before teardown.  Root cause: a header freed on the async/generator
 * path (async_func_init) remains enlisted on gc_obj_list, so the per-child
 * decref walk writes through a dangling node.  Forcing JS_RunGC while the
 * graph is still live exercises gc_decref_child on child edges rather than
 * only the top-level object seen at JS_FreeRuntime time. */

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
    reset_nbinterrupts();

    /* Wrap the fuzz bytes so the parser starts inside the generator/async
     * dialect that drives async_func_init.  The fuzz payload becomes the
     * generator body; the fuzzer's seed (a generator with with()/for(let i in))
     * remains valid JS inside this container, and mutations vary the body. */
    static const char pre[] =
        "var __g;try{__g=(function*(){try{with({a:1}){";
    static const char post[] =
        "}}catch(e){}yield;})();__g.next();}catch(e){}";

    size_t total = sizeof(pre) - 1 + size + sizeof(post) - 1;
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    size_t off = 0;
    memcpy(buf + off, pre, sizeof(pre) - 1);        off += sizeof(pre) - 1;
    memcpy(buf + off, data, size);                  off += size;
    memcpy(buf + off, post, sizeof(post) - 1);      off += sizeof(post) - 1;
    buf[off] = 0;

    JSValue val = JS_Eval(ctx, buf, off, "<h3>", JS_EVAL_TYPE_GLOBAL);
    free(buf);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    /* Also eval the raw fuzz bytes directly so paths that do not fit the
     * generator wrapper still get driven (e.g. top-level async/for-of). */
    {
        char *raw = (char *)malloc(size + 1);
        if (raw) {
            memcpy(raw, data, size);
            raw[size] = 0;
            JSValue v2 = JS_Eval(ctx, raw, size, "<h3raw>", JS_EVAL_TYPE_GLOBAL);
            free(raw);
            if (!JS_IsException(v2))
                js_std_loop(ctx);
            JS_FreeValue(ctx, v2);
        }
    }

    /* NEW ROUTE: force explicit GC passes over the still-live object graph.
     * This drives gc_decref -> mark_children -> gc_decref_child across child
     * edges of the generator/async state while the runtime is otherwise live,
     * instead of reaching that walk only inside JS_FreeRuntime teardown. */
    JS_RunGC(rt);

    /* Oracle: a second GC pass on a quiescent runtime must be stable.  Any
     * correct GC is idempotent here — running it again changes nothing that
     * could make the third run misbehave.  A list corrupted by a stale
     * enlisted header would already have trapped in the sanitizer on the
     * first/second pass; we additionally run it enough times that a
     * re-enlistment bug (node freed yet re-added) surfaces as a UAF rather
     * than silently lingering until teardown. */
    JS_RunGC(rt);
    JS_RunGC(rt);

    /* Standard teardown — still reaches JS_FreeRuntime -> gc_decref. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}