/* Copyright 2020 Google Inc.

 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at

 http://www.apache.org/licenses/LICENSE-2.0

 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.
 */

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
 * Root cause: GC teardown (gc_decref / gc_scan / gc_free_cycles via
 * JS_RunGCInternal via JS_FreeRuntime) assumes every JSGCObjectHeader still
 * on rt->gc_obj_list is a live, correctly-linked list node. The
 * async/generator path (async_func_init / js_generator_function_call) frees
 * an object's backing storage while its GC header stays enlisted, so later
 * list_del/list_add_tail on that node write through dangling prev/next.
 *
 * gc_scan_incref_child is the parallel site: JS_RunGCInternal calls gc_scan
 * right after gc_decref, and gc_scan walks the SAME (now corrupted) list,
 * doing list_del(&p->link)+list_add_tail(...) on any resurrected
 * (ref_count==1) cycle member. If a freed-but-enlisted generator/async state
 * header is revived during that scan pass, the unchecked list_del fires on a
 * dangling node.
 *
 * Route (identical to the PoC): feed the fuzz bytes as a JS source string to
 * JS_Eval exactly as the reference harness does; after running jobs, tear the
 * runtime down with JS_FreeRuntime, which runs the GC passes. To bias toward
 * gc_scan rather than only gc_decref, we additionally force explicit GC runs
 * (JS_RunGC) BEFORE teardown, which exercise gc_scan_incref_child on the live
 * heap left by the generator/async script, maximising the chance a resurrected
 * cycle member is visited by the scan pass.
 *
 * The PoC byte-to-API mapping is preserved VERBATIM from fuzz_eval.c: the
 * whole input is copied, NUL-terminated, and passed as (ptr, size) to JS_Eval
 * with JS_EVAL_TYPE_GLOBAL. The fuzzer owns the script; we add no prefix and
 * do not clamp or re-encode. Exploration is the extra JS_RunGC calls and the
 * re-entrant eval below.
 */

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

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* Primary eval: identical byte-to-API mapping as the reference harness. */
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);

        /* EXPLORE: drive the generator/async heap state through explicit GC
           passes before teardown. JS_RunGC -> JS_RunGCInternal exercises
           gc_decref, then gc_scan (gc_scan_incref_child), then
           gc_free_cycles over the live heap, which is where a resurrected
           (ref_count==1) cycle member is visited by the scan pass. */
        JS_RunGC(rt);

        /* Re-entrant use: run the same script a second time so any pending
           async/generator state accumulates additional enlisted GC headers,
           then GC again. This widens the window for a freed-but-enlisted
           node to be reached by gc_scan. */
        JSValue val2 = JS_Eval(ctx, (const char *)null_terminated_data, size,
                               "<none>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(val2)) {
            js_std_loop(ctx);
            JS_RunGC(rt);
        }
        JS_FreeValue(ctx, val2);

        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(null_terminated_data);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    /* Teardown GC passes: gc_decref -> gc_scan (gc_scan_incref_child) ->
       gc_free_cycles over rt->gc_obj_list, reaching list_del. */
    JS_FreeRuntime(rt);
    return 0;
}