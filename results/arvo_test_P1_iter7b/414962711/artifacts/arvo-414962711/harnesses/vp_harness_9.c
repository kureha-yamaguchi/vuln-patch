#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/*
 * H6: compact_properties sibling route.
 *
 * Root cause under study: GC teardown (gc_decref/JS_RunGCInternal/JS_FreeRuntime)
 * assumes every JSGCObjectHeader on rt->gc_obj_list is a valid, linked node.
 * compact_properties also does list_del(&old_sh->header.link) then frees the
 * old shape, relocating the shape's GC header on gc_obj_list.
 *
 * Strategy: let the fuzzer drive a script that creates objects with many
 * properties and then deletes enough of them to force property compaction
 * (compact_properties), relocating shape headers on gc_obj_list. Then drive
 * the SAME parsed/executed state through an explicit JS_RunGC() call (a route
 * no accepted harness takes before teardown) so the shape-header relinking is
 * exercised by the live collector, not only at JS_FreeRuntime time.
 *
 * To avoid the unrelated OOM/parse-error js_shape_hash_unlink crash, we:
 *   - prepend a fixed, syntactically valid scaffold that exercises object
 *     property add/delete (the compaction dialect) deterministically;
 *   - append the fuzz bytes as the body of that scaffold so mutations vary
 *     the property churn but cannot turn the whole program into a parse-error
 *     backtrace-OOM path as easily;
 *   - keep the fuzz bytes' bytes-to-API mapping identical (NUL-terminated
 *     source text handed to JS_Eval, no re-encoding) so the recorded PoC
 *     remains a valid seed.
 */

static const char PRELUDE[] =
    "var __o = {};\n"
    "function __churn(n){\n"
    "  for (var k = 0; k < n; k++) __o['p'+k] = k;\n"
    "  for (var k = 0; k < n; k++) delete __o['p'+k];\n"
    "  for (var k = 0; k < (n>>1); k++) __o['q'+k] = k;\n"
    "}\n"
    "try { __churn(64); } catch(e) {}\n"
    "try { __churn(128); } catch(e) {}\n"
    "/* fuzzer body follows */\n";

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

    size_t pre_len = sizeof(PRELUDE) - 1;
    /* total buffer: prelude + fuzz bytes + NUL */
    char *buf = malloc(pre_len + size + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, PRELUDE, pre_len);
    /* keep the PoC bytes-to-API mapping: raw bytes spliced as source text */
    memcpy(buf + pre_len, data, size);
    buf[pre_len + size] = 0;

    reset_nbinterrupts();

    /* The byte length passed to JS_Eval excludes the trailing NUL, like the
       reference harness. */
    JSValue val = JS_Eval(ctx, buf, pre_len + size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        /* Drive the live collector over the (possibly compacted) shapes while
           the state is still live -- a route the reference harness never takes
           before teardown. This exercises compact_properties' relocated shape
           headers on gc_obj_list through the GC pass directly. */
        JS_RunGC(rt);
        js_std_loop(ctx);
        /* Second GC after any pending jobs ran, to re-walk gc_obj_list. */
        JS_RunGC(rt);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(buf);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}