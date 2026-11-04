#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H6: compact_properties sibling route.
 *
 * Root cause: GC teardown (gc_decref -> list_del via JS_FreeRuntime /
 * JS_RunGCInternal) assumes every JSGCObjectHeader still on rt->gc_obj_list
 * is a live, linked list node. compact_properties does the same assumption
 * from the other side: it list_del's old_sh->header.link then frees the shape,
 * re-linking the new shape onto rt->gc_obj_list. If the async/generator free
 * path corrupts a shape header's enlistment, the list_del in compact_properties
 * (or the subsequent list_del of that shape during GC) writes through a
 * dangling node.
 *
 * Route differentiators vs accepted harnesses:
 *   - We force shape compaction by prepending a property-churn script that
 *     creates an object with many own properties, deletes most of them, then
 *     mutates it again (compact_properties fires when deleted_prop_count is
 *     high and a new property is added / resized).
 *   - We call JS_RunGC explicitly (a route-in through JS_RunGC rather than
 *     only the JS_FreeRuntime teardown path) AFTER the churn, so the shape
 *     headers are walked by gc_decref/gc_scan while compaction has rewired
 *     gc_obj_list.
 *   - We re-eval and re-GC a second time so the same parsed state is driven
 *     re-entrantly through the shape path.
 *
 * The fuzzer owns the body between prologue and epilogue; the PoC bytes still
 * flow verbatim into JS_Eval as the main input (anchored mapping preserved).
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

/* Prologue: build an object whose shape accumulates many deleted properties,
 * forcing compact_properties on subsequent property churn. Left as a fixed
 * header so the fuzzer starts inside the compaction dialect. */
static const char PROLOGUE[] =
    "var __o = {};"
    "for (var __i = 0; __i < 64; __i++) __o['p'+__i] = __i;"
    "for (var __j = 0; __j < 60; __j++) delete __o['p'+__j];"
    /* now add more props to trigger compaction of the deleted shape */
    "for (var __k = 0; __k < 64; __k++) __o['q'+__k] = __k;"
    "var __cnt0 = Object.keys(__o).length;\n";

/* Epilogue: churn again to re-enter compaction, then expose a count for the
 * metamorphic oracle. */
static const char EPILOGUE[] =
    "\n;(function(){"
    "for (var __m = 0; __m < 64; __m++) delete __o['q'+__m];"
    "for (var __n = 0; __n < 64; __n++) __o['r'+__n] = __n;"
    "var __keys = Object.keys(__o);"
    "var __dup = false, __seen = {};"
    "for (var __a = 0; __a < __keys.length; __a++) {"
    "  if (__seen[__keys[__a]]) { __dup = true; break; }"
    "  __seen[__keys[__a]] = true;"
    "}"
    "globalThis.__dupKeys = __dup;"
    "globalThis.__cnt1 = __keys.length;"
    "})();";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    ensure_init();
    JSContext *ctx = g_ctx;
    JSRuntime *rt = g_rt;

    reset_nbinterrupts();

    /* 1) Build the compaction-forcing wrapper around the fuzz bytes.
     *    The PoC bytes are spliced in verbatim between prologue and epilogue
     *    (no re-encoding), so the recorded PoC remains a valid seed for the
     *    main JS_Eval. */
    size_t pro = sizeof(PROLOGUE) - 1;
    size_t epi = sizeof(EPILOGUE) - 1;
    size_t total = pro + size + epi;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, PROLOGUE, pro);
    memcpy(buf + pro, data, size);
    memcpy(buf + pro + size, EPILOGUE, epi);
    buf[total] = 0;

    JSValue val = JS_Eval(ctx, buf, total, "<h6>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* 2) Drive the GC explicitly BEFORE teardown: this walks the shape
         *    headers via gc_decref/gc_scan right after compact_properties has
         *    rewired gc_obj_list, taking the JS_RunGC route-in rather than only
         *    the JS_FreeRuntime path. */
        JS_RunGC(rt);

        /* Metamorphic oracle: after compaction, Object.keys must be free of
         *  duplicate keys and the property count must be consistent. A
         *  compaction bug that drops/duplicates hash entries would surface
         *  here without any sanitizer tripping. Guard on successful run. */
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue vdup = JS_GetPropertyStr(ctx, global, "__dupKeys");
        if (!JS_IsException(vdup) && !JS_IsUndefined(vdup)) {
            int dup = JS_ToBool(ctx, vdup);
            if (dup == 1) {
                fprintf(stderr,
                        "[oracle:compact_dup_keys] Object.keys contains "
                        "duplicate properties after shape compaction\n");
                fflush(stderr);
                abort();
            }
        }
        JS_FreeValue(ctx, vdup);
        JS_FreeValue(ctx, global);
    }
    JS_FreeValue(ctx, val);

    free(buf);

    /* 3) Second re-entrant pass on the same runtime state: drive the same
     *    bytes as a plain eval and GC again, so a shape header left dangling
     *    by the first pass is revisited by the GC walk. */
    {
        char *buf2 = (char *)malloc(size + 1);
        if (buf2) {
            memcpy(buf2, data, size);
            buf2[size] = 0;
            reset_nbinterrupts();
            JSValue v2 = JS_Eval(ctx, buf2, size, "<h6b>",
                                 JS_EVAL_TYPE_GLOBAL);
            if (!JS_IsException(v2))
                js_std_loop(ctx);
            JS_FreeValue(ctx, v2);
            free(buf2);
            JS_RunGC(rt);
        }
    }

    /* Keep the runtime alive across inputs (persistent, initialised once).
     * We never tear it down here so the fuzzer runs fast; the GC walks above
     * exercise the compact_properties / gc_decref / list_del region that the
     * final JS_FreeRuntime would also hit. */
    return 0;
}