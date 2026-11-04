#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* H2: gc_scan_incref_child.
 *
 * Root cause: the GC tear-down / scan code assumes every JSGCObjectHeader on
 * rt->gc_obj_list (and tmp_obj_list) is a live, correctly-linked node. The
 * async/generator path (async_func_init via js_generator_function_call) can
 * free an object's backing storage while its header stays enlisted, so a later
 * list_del/list_add through that header writes dangling prev/next.
 *
 * The PoC crashed in gc_decref (the first scan pass). gc_scan() runs
 * immediately after gc_decref and drives gc_scan_incref_child over the same
 * list: for any object whose ref_count transitions 0->1 it does
 *   list_del(&p->link); list_add_tail(&p->link, &rt->gc_obj_list);
 * i.e. the sibling unchecked list_del. To surface THAT frame instead of the
 * gc_decref one, we force explicit GC cycles (JS_RunGC -> JS_RunGCInternal ->
 * gc_scan) DURING the lifetime of the script-created async/generator state,
 * and interleave re-entrant evaluation so that a resurrected (ref_count==1)
 * cycle member is visited in the scan pass.
 *
 * NEW ROUTE vs. accepted set: we call JS_RunGC repeatedly *interleaved with
 * re-entrant JS_Eval of the same fuzzed bytes* before any teardown, instead of
 * only hitting the GC via the single JS_FreeRuntime teardown. The scan pass
 * therefore walks a list corrupted mid-execution.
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
    if (size < 2)
        return 0;

    /* Carve control fields from the first bytes; hand libFuzzer the full
       range for both. These decide how aggressively we force interleaved GC
       scan passes against partially-constructed async/generator GC state. */
    unsigned gc_rounds = (unsigned)data[0];   /* 0..255 forced GC cycles */
    unsigned eval_rounds = (unsigned)data[1]; /* 0..255 re-entrant evals  */

    /* The script payload is the remainder, mapped EXACTLY as the reference
       harness maps it: raw bytes -> NUL-terminated buffer, length == size
       (final NUL not counted), same eval flags. The PoC remains a valid seed
       because its script bytes flow straight into JS_Eval. */
    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    ensure_init();

    char *buf = (char *)malloc(plen + 1);
    if (!buf)
        return 0;
    memcpy(buf, payload, plen);
    buf[plen] = 0;

    reset_nbinterrupts();

    /* Clamp only the loop counts so the harness stays fast; the *values*
       themselves came straight from the fuzz bytes. */
    if (eval_rounds == 0)
        eval_rounds = 1;
    if (eval_rounds > 4)
        eval_rounds = 4;
    unsigned gc_cap = gc_rounds & 0x7; /* up to 7 interleaved GC passes */

    JSValue last = JS_UNDEFINED;

    for (unsigned r = 0; r < eval_rounds; r++) {
        /* Evaluate the fuzzed script. The PoC builds an async/generator
           closure whose call path (js_generator_function_call ->
           async_func_init) frees backing storage while a GC header stays
           enlisted. */
        JSValue val = JS_Eval(g_ctx, buf, plen, "<none>", JS_EVAL_TYPE_GLOBAL);

        if (!JS_IsException(val)) {
            /* Pump pending jobs: generator/async resumption runs here, which
               is where async_func_init's free occurs. */
            js_std_loop(g_ctx);
        }

        /* Force the scan pass over whatever GC list state the (possibly
           half-torn-down) async/generator objects left behind. This is the
           NEW route: gc_scan_incref_child gets to walk the list while the
           script-created cycle is still around, not only at teardown. */
        for (unsigned g = 0; g <= gc_cap; g++) {
            JS_RunGC(g_rt);
        }

        if (!JS_IsException(last))
            JS_FreeValue(g_ctx, last);
        last = val;

        /* A trailing GC after freeing the previous result: this can drop a
           cycle member's refcount to 0 and then another evaluation round can
           resurrect it (0->1), which is exactly the transition
           gc_scan_incref_child handles with its unchecked list_del. */
        JS_RunGC(g_rt);
    }

    if (!JS_IsException(last))
        JS_FreeValue(g_ctx, last);

    /* One more explicit scan cycle before we leave this input, so that on the
       FIXED build the fuzzer keeps exploring the interleaved-GC route rather
       than only the teardown route. We deliberately do NOT tear down the
       runtime per input: it is reused (static), so accumulated GC state across
       inputs keeps the scan list under continuous pressure. */
    JS_RunGC(g_rt);

    free(buf);
    return 0;
}