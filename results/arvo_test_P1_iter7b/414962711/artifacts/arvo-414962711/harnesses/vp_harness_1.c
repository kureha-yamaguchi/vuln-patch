#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * H2: gc_scan_incref_child.
 *
 * Root cause: the GC teardown (JS_FreeRuntime -> JS_RunGCInternal -> gc_decref
 * / gc_scan) assumes every JSGCObjectHeader on rt->gc_obj_list is a live,
 * validly-linked list node. The async/generator function path
 * (async_func_init via js_generator_function_call) frees an object's backing
 * storage while its GC header remains enlisted, so a later list_del writes
 * through dangling prev/next pointers.
 *
 * The recorded PoC surfaced the UAF in gc_decref's list_del. This harness
 * drives the SAME eval+teardown route but shapes the script so that
 * gc_scan (the pass immediately after gc_decref inside JS_RunGCInternal)
 * revisits the corrupted list: gc_scan walks gc_obj_list and, via
 * gc_scan_incref_child, resurrects (ref_count 0 -> 1) members of a cycle,
 * doing list_del + list_add_tail on each one. A freed-but-enlisted
 * async/generator header reached during that resurrection hits the same
 * stale-pointer write along a path the PoC never exercised.
 *
 * To bias the GC into the "resurrection" branch of gc_scan_incref_child, we
 * want the dying generator/async state to participate in a reference cycle
 * whose members briefly reach ref_count 0 and then get incref'd back during
 * gc_scan. We therefore:
 *   - keep the reference harness's exact bytes->API mapping for the main
 *     script (raw NUL-terminated eval, same flags) so the seed PoC stays
 *     valid and the fuzzer's mutations drive the generator path;
 *   - wrap the fuzzed script inside a cyclic generator/async scaffold so the
 *     objects that the async_func_init free leaves behind are linked into a
 *     cycle that gc_scan must walk;
 *   - force extra GC passes (JS_RunGC) BEFORE teardown so gc_scan runs over
 *     the (possibly) corrupted list while objects are still being created /
 *     torn down, giving the scan pass more chances to touch a stale node.
 *
 * Everything is driven through the real public API; no internal functions
 * are called directly.
 */

static JSRuntime *g_rt;
static JSContext *g_ctx;

static void ensure_init(void) {
    if (g_rt)
        return;
    g_rt = JS_NewRuntime();
    g_ctx = JS_NewContext(g_rt);
    test_one_input_init(g_rt, g_ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * Fresh runtime/context per input so the teardown path (the region we
     * probe) runs for every input and so a corrupted gc_obj_list cannot leak
     * across executions.
     */
    JSRuntime *rt = JS_NewRuntime();
    if (!rt)
        return 0;
    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /*
     * Carve a one-byte "mode" selector from the front so the fuzzer can steer
     * between scaffolds, but keep the whole rest of the buffer as the raw
     * script body (same bytes->string construction as the reference harness).
     * We never clamp the script bytes.
     */
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /*
     * Build the eval buffer. We splice the fuzzed body verbatim into a cyclic
     * generator/async scaffold chosen by `mode`, so the GC has a cycle to
     * resurrect during gc_scan. The scaffold is fixed container text; the
     * fuzzed bytes are the payload. When body_len is 0 we still emit the
     * scaffold.
     */
    static const char *pre_tbl[4] = {
        /* mode 0: plain -- exactly the reference mapping (no scaffold) */
        "",
        /* mode 1: generator participating in a self-cycle, then eval body */
        "var __a={};function* __g(){ __a.g=__g; yield; with(__a){} }"
        "var __it=__g(); __it.next(); __a.self=__a;\n",
        /* mode 2: async function (async_func_init path) building a cycle */
        "var __b={}; async function __af(){ __b.f=__af; await __b; }"
        "__b.self=__b; try{__af();}catch(e){}\n",
        /* mode 3: async generator (parallel async-path) with cyclic queue */
        "var __c={}; async function* __ag(){ __c.g=__ag; yield __c; await 0; }"
        "var __ai=__ag(); try{__ai.next();}catch(e){} __c.self=__c;\n",
    };
    const char *pre = pre_tbl[mode & 3];
    size_t pre_len = strlen(pre);

    size_t total = pre_len + body_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, pre, pre_len);
    memcpy(buf + pre_len, body, body_len);
    buf[total] = 0;

    reset_nbinterrupts();

    /* Primary eval: the fuzzed generator/async script, same flags as ref. */
    JSValue val = JS_Eval(ctx, buf, total, "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
    }
    JS_FreeValue(ctx, val);

    /*
     * Force explicit GC cycles *before* teardown. JS_RunGC -> JS_RunGCInternal
     * runs gc_decref then gc_scan (gc_scan_incref_child) over the live
     * gc_obj_list. If the async/generator free left a stale-but-enlisted
     * header in a resurrectable cycle, the resurrection branch of
     * gc_scan_incref_child (ref_count 0 -> 1 => list_del+list_add_tail) hits
     * the dangling node here, distinct from the PoC's gc_decref site.
     *
     * Run a couple of passes: the first may create/settle the cycle, the
     * second scans it.
     */
    JS_RunGC(rt);
    JS_RunGC(rt);

    free(buf);

    /*
     * Final teardown: JS_FreeRuntime -> JS_RunGCInternal runs the same
     * gc_decref/gc_scan passes one last time over whatever remains enlisted,
     * matching the recorded crash's frame ordering.
     */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    (void)ensure_init; /* keep the single-init helper referenced */
    (void)g_ctx;
    return 0;
}