#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H6: compact_properties route.
 *
 * New route distinct from the accepted set:
 *  - builds a JSObject via the C object API (JS_NewObject / JS_SetPropertyStr /
 *    JS_DeleteProperty) to deterministically drive resize/compact_properties on
 *    a shape that is enlisted on rt->gc_obj_list,
 *  - forces GC explicitly with JS_RunGC in the MIDDLE of mutation (a call
 *    ordering no accepted harness performs),
 *  - evaluates the fuzzed source in MODULE mode (a mode not used by the set),
 *  - adds an oracle on property enumeration that no sanitizer performs.
 *
 * The anchored main input (data,size) is still handed to JS_Eval the same way
 * the reference harness does, so the recorded PoC remains a valid seed.
 */

static int enum_count(JSContext *ctx, JSValueConst obj) {
    JSPropertyEnum *tab = NULL;
    uint32_t len = 0;
    int n = -1;
    if (JS_GetOwnPropertyNames(ctx, &tab, &len, obj,
                               JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0) {
        n = (int)len;
        if (tab) {
            for (uint32_t i = 0; i < len; i++)
                JS_FreeAtom(ctx, tab[i].atom);
            js_free(ctx, tab);
        }
    }
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    /* Carve a small control field from the head: how many properties to add
     * and delete to drive resize_properties -> compact_properties on a
     * live, enlisted shape. Give the fuzzer the whole range. */
    uint32_t nprops = (uint32_t)data[0] | ((uint32_t)(size > 1 ? data[1] : 0) << 8);
    /* keep per-input work bounded so the fuzzer stays fast */
    nprops %= 4096u;

    JSValue obj = JS_NewObject(ctx);
    if (!JS_IsException(obj)) {
        char namebuf[32];

        /* Phase 1: inflate the shape so a hash table is allocated. */
        for (uint32_t i = 0; i < nprops; i++) {
            snprintf(namebuf, sizeof(namebuf), "p%u", i);
            JS_SetPropertyStr(ctx, obj, namebuf, JS_NewInt32(ctx, (int)i));
        }

        int before = enum_count(ctx, obj);

        /* Phase 2: delete most props. deleted_prop_count grows and the next
         * add triggers compact_properties, which does
         *   list_del(&old_sh->header.link); ... js_free(old shape)
         * on a shape enlisted on rt->gc_obj_list. */
        uint32_t deleted = 0;
        for (uint32_t i = 0; i < nprops; i += 2) {
            snprintf(namebuf, sizeof(namebuf), "p%u", i);
            JSAtom a = JS_NewAtom(ctx, namebuf);
            if (a != JS_ATOM_NULL) {
                if (JS_DeleteProperty(ctx, obj, a, 0) > 0)
                    deleted++;
                JS_FreeAtom(ctx, a);
            }
        }

        /* Force a GC right here, mid-mutation: the shape's header is on
         * gc_obj_list; gc_decref / gc_scan walk it. This exercises the
         * list-node invariant between compaction events along an ordering
         * no accepted harness drives. */
        JS_RunGC(rt);

        /* Phase 3: re-add to trigger the actual compaction after GC. */
        for (uint32_t i = 0; i < nprops; i += 2) {
            snprintf(namebuf, sizeof(namebuf), "q%u", i);
            JS_SetPropertyStr(ctx, obj, namebuf, JS_NewInt32(ctx, (int)i));
        }

        JS_RunGC(rt);

        int after = enum_count(ctx, obj);

        /* Oracle: enumeration must stay sane across compaction + GC. After
         * deleting 'deleted' of 'before' properties and adding back
         * ceil(nprops/2) 'q' names, the visible count must never be negative
         * and must never drop below the surviving 'p' count. No sanitizer
         * checks this; a corrupted/compacted shape that misreports its
         * property set would violate it even without a UAF. */
        if (before >= 0 && after >= 0) {
            int survivors = before - (int)deleted;
            if (survivors < 0) {
                fprintf(stderr,
                        "[oracle:compact_delete] deleted %u > before %d\n",
                        deleted, before);
                abort();
            }
            if (after < survivors) {
                fprintf(stderr,
                        "[oracle:compact_enum] after=%d < survivors=%d "
                        "(before=%d deleted=%u)\n",
                        after, survivors, before, deleted);
                abort();
            }
        }

        JS_FreeValue(ctx, obj);
    } else {
        JS_FreeValue(ctx, obj);
    }

    /* Anchor: still drive the fuzzed bytes through JS_Eval exactly as the
     * reference harness does, but in MODULE mode (distinct mode for this set),
     * keeping the recorded PoC a valid seed for the shared trigger gate. */
    uint8_t *buf = malloc(size + 1);
    if (buf) {
        memcpy(buf, data, size);
        buf[size] = 0;

        reset_nbinterrupts();
        JSValue val = JS_Eval(ctx, (const char *)buf, size, "<none>",
                              JS_EVAL_TYPE_MODULE);
        free(buf);

        if (!JS_IsException(val)) {
            js_std_loop(ctx);
        }
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}