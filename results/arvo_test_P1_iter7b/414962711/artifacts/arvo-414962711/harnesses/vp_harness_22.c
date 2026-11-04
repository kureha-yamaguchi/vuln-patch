#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H8: js_free_module_def
 *
 * Route: eval the fuzzed source as an ES module (JS_EVAL_TYPE_MODULE) so that
 * JSModuleDef objects are created and enlisted on the runtime's module list.
 * Teardown (JS_FreeContext -> js_free_modules -> js_free_module_def) then runs
 * list_del(&m->link) on each module header, which makes the same assumption the
 * crash's gc_decref path makes: the enlisted node is still a valid list member.
 *
 * We take the standard fuzz_eval setup (same bytes->JS_Eval mapping so the
 * recorded PoC remains a valid seed), but drive the SAME source text through
 * JS_EVAL_TYPE_MODULE before the ordinary teardown, opening a new route into the
 * module-free list_del site that no accepted harness exercises.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
    test_one_input_init(rt, ctx);

    uint8_t *null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();

    /* First byte selects the eval dialect, remainder is the real source.
       Give the fuzzer the whole range of the selector so it can flip between
       the module path (new route) and the global path (anchors the PoC). */
    int sel = null_terminated_data[0];
    const char *src = (const char *)null_terminated_data;
    size_t srclen = size;

    int eval_flags;
    if (sel & 1) {
        /* ES module mode: creates JSModuleDef objects enlisted on the runtime
           module list; js_free_module_def's list_del runs at teardown. */
        eval_flags = JS_EVAL_TYPE_MODULE;
    } else {
        eval_flags = JS_EVAL_TYPE_GLOBAL;
    }

    JSValue val = JS_Eval(ctx, src, srclen, "<input>", eval_flags);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    } else {
        JS_FreeValue(ctx, val);
    }

    free(null_terminated_data);

    /* Teardown order: free context first (drives js_free_modules ->
       js_free_module_def -> list_del on each module header) then the runtime
       (drives gc teardown). This is the direct route to H8. */
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}