#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H3: gc_decref_child via mark_children.
 *
 * Route divergence from the reference harness:
 *   - After evaluating the fuzzed script we call JS_RunGC(rt) EXPLICITLY.
 *     JS_RunGC -> JS_RunGCInternal -> gc_decref -> mark_children(gc_decref_child)
 *     runs a full decref/scan/free-cycles pass on the LIVE object graph that
 *     the script built (generator / async-function states and their children),
 *     instead of only touching GC at JS_FreeRuntime teardown as every accepted
 *     harness does. This drives gc_decref_child over child edges of generator/
 *     async states -- the H3 sibling site -- while the runtime is still alive.
 *   - We additionally re-run the same bytes in the generator-biasing wrapper so
 *     the mutated PoC keeps producing generator/async graphs.
 *
 * The fuzzer owns the script bytes (spliced verbatim, NUL-terminated, same
 * mapping as the reference harness so the recorded PoC remains a valid seed).
 *
 * We wrap the fuzzed text in a generator-call context and swallow exceptions so
 * we do NOT force the destructuring/compiler path that produced the unrelated
 * get_prev_opcode heap-buffer-overflow; we only want well-formed graphs that
 * survive long enough for an explicit GC to walk their children.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;
    /* keep per-input work small and bounded */
    if (size > (1u << 20))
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

    /* ---- Anchor: evaluate the fuzzed bytes exactly as the reference harness. */
    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Let any pending generator/async jobs partially run so async_func_init
           backing storage gets allocated/freed, building the graph H3 walks. */
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);

    /* ---- New route: drive the fuzzed source through a generator-biasing
       wrapper so mutated inputs keep producing generator/async object graphs
       whose children can reach refcount 0 during an explicit decref pass. */
    {
        /* Build:  (function*(){ <src> })  -- just defining, then forcing a GC.
           Defining a generator function allocates function bytecode / closures
           whose GC headers become children decref'd by gc_decref_child. */
        static const char pre[]  = "(function*(){";
        static const char post[] = "});";
        size_t wlen = sizeof(pre) - 1 + size + sizeof(post) - 1;
        char *wrapped = malloc(wlen + 1);
        if (wrapped) {
            size_t off = 0;
            memcpy(wrapped + off, pre, sizeof(pre) - 1); off += sizeof(pre) - 1;
            memcpy(wrapped + off, data, size);           off += size;
            memcpy(wrapped + off, post, sizeof(post) - 1); off += sizeof(post) - 1;
            wrapped[off] = 0;

            JSValue v2 = JS_Eval(ctx, wrapped, off, "<gen>", JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(v2))
                js_std_loop(ctx);
            JS_FreeValue(ctx, v2);
            free(wrapped);
        }
    }

    free(null_terminated_data);

    /* ---- The distinct call: explicit GC over the LIVE graph.
       This reaches gc_decref -> mark_children(gc_decref_child) -> (H3) list_del
       on child headers that hit refcount 0, on a path no accepted harness
       drives (they only trigger GC implicitly at JS_FreeRuntime). */
    JS_RunGC(rt);
    /* A second pass: re-entering GC after the first may expose a header that a
       prior pass left in an inconsistent enlisted/unlinked state. */
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}