#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H6: compact_properties sibling route.
 *
 * Root cause under test: GC teardown (gc_decref/JS_RunGCInternal/JS_FreeRuntime)
 * assumes every JSGCObjectHeader on rt->gc_obj_list is a live, validly linked
 * list node. compact_properties does list_del(&old_sh->header.link) then frees
 * the old shape allocation; if a shape header is enlisted-but-stale, the same
 * dangling prev/next write occurs.
 *
 * New route (no accepted harness drives these):
 *   - compile the PoC bytes as a MODULE function object (JS_EVAL_FLAG_COMPILE_ONLY)
 *     so a bytecode/module GC object sits on gc_obj_list, then serialize/
 *     deserialize it via JS_WriteObject / JS_ReadObject and run it with
 *     JS_EvalFunction. This exercises the module teardown + bytecode free path.
 *   - then run an explicit second script that forces shape compaction
 *     (create object, delete many properties) and invoke JS_RunGC so that
 *     compact_properties runs over objects still enlisted on gc_obj_list.
 *
 * The PoC bytes are fed to JS_Eval exactly as the reference harness does, so
 * the recorded PoC still reaches the anchored GC teardown crash.
 */

static const char *kCompactDriver =
    "(function(){"
    "  var o = {};"
    "  for (var i = 0; i < 64; i++) o['p'+i] = i;"
    "  for (var i = 0; i < 60; i++) delete o['p'+i];"  /* force compaction */
    "  o.resurrectA = 1; o.resurrectB = 2; o.resurrectC = 3;"
    "  return o;"
    "})();";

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

    uint8_t *buf = malloc(size + 1);
    if (!buf) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = 0;

    reset_nbinterrupts();

    /* ---- NEW ROUTE: compile the PoC as a module function, serialize,
     * deserialize, and run via JS_EvalFunction. This places bytecode/module
     * GC objects on gc_obj_list and drives the module teardown path.
     * Carve one control byte to select the eval mode so libFuzzer can steer. */
    uint8_t mode_sel = data[0];

    if ((mode_sel & 1) == 0) {
        /* Compile-only as a module: produces a function-object value whose
         * bytecode sits on the GC list but is not yet executed. */
        JSValue compiled = JS_Eval(ctx, (const char *)buf, size, "<mod>",
                                   JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (!JS_IsException(compiled)) {
            /* Round-trip the compiled object through the bytecode writer/reader
             * (new project functions: JS_WriteObject / JS_ReadObject). */
            size_t out_len = 0;
            uint8_t *out = JS_WriteObject(ctx, &out_len, compiled,
                                          JS_WRITE_OBJ_BYTECODE);
            if (out) {
                JSValue rd = JS_ReadObject(ctx, out, out_len,
                                           JS_READ_OBJ_BYTECODE);
                if (!JS_IsException(rd)) {
                    /* Execute the deserialized module/function value. This
                     * reaches module instantiation + eval + later teardown. */
                    JSValue res = JS_EvalFunction(ctx, rd);
                    if (!JS_IsException(res)) {
                        js_std_loop(ctx);
                        JS_FreeValue(ctx, res);
                    } else {
                        JSValue e = JS_GetException(ctx);
                        JS_FreeValue(ctx, e);
                    }
                    /* JS_EvalFunction consumes rd; do not free it again. */
                } else {
                    JS_FreeValue(ctx, rd);
                }
                js_free(ctx, out);
            }
            JS_FreeValue(ctx, compiled);
        } else {
            JSValue e = JS_GetException(ctx);
            JS_FreeValue(ctx, e);
        }
    }

    /* ---- ANCHOR: feed the PoC bytes to JS_Eval exactly as the reference
     * harness does (same byte-to-API mapping, no prefix consumed from the
     * payload itself, same length and global eval type). This keeps the
     * recorded PoC a valid trigger seed. */
    JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                          JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JSValue e = JS_GetException(ctx);
        JS_FreeValue(ctx, e);
    }

    /* ---- EXPLORE compact_properties: run a deterministic driver that forces
     * shape compaction, then trigger GC so the GC machinery walks gc_obj_list
     * (and any enlisted shape headers produced by the PoC's generator/async
     * path) while compaction has mutated shape enlistment. */
    JSValue cres = JS_Eval(ctx, kCompactDriver, strlen(kCompactDriver),
                           "<compact>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(cres)) {
        /* Force a full GC pass over the current object/shape set. */
        JS_RunGC(rt);
        js_std_loop(ctx);
        JS_FreeValue(ctx, cres);
    } else {
        JSValue e = JS_GetException(ctx);
        JS_FreeValue(ctx, e);
    }

    /* A second GC pass after freeing the driver result — exercises gc_decref /
     * gc_scan over whatever shapes/bytecode remain enlisted. */
    JS_RunGC(rt);

    free(buf);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}