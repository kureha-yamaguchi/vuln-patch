#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static size_t marked_objects;

static void count_marked_object(JSRuntime *rt, JSGCObjectHeader *header)
{
    (void)rt;
    (void)header;
    marked_objects++;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size == SIZE_MAX)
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

    /*
     * Establish a suspended async-generator state. The first fuzz byte
     * controls the full range of captured closures; it is not consumed
     * from the source evaluated below.
     */
    char scaffold[512];
    int scaffold_len = snprintf(
        scaffold, sizeof(scaffold),
        "(function(){"
        "let box={value:%u}, captures=[];"
        "for(let i=0;i<%u;i++) captures.push(()=>box.value);"
        "async function* g(){"
        "  let saved=captures;"
        "  yield saved.length;"
        "  await 0;"
        "  return saved.length ? saved[0]() : box.value;"
        "}"
        "let it=g(); it.next(); return it;"
        "})()",
        (unsigned)data[0], (unsigned)data[0]);

    if (scaffold_len > 0 && (size_t)scaffold_len < sizeof(scaffold)) {
        reset_nbinterrupts();
        JSValue state = JS_Eval(ctx, scaffold, (size_t)scaffold_len,
                                "<async-state>", JS_EVAL_TYPE_GLOBAL);
        if (!JS_IsException(state)) {
            js_std_loop(ctx);
            marked_objects = 0;
            JS_MarkValue(rt, state, count_marked_object);
            JS_FreeValue(ctx, state); /* Release the suspended state. */
            if (marked_objects)
                JS_RunGC(rt);
        } else {
            JSValue exception = JS_GetException(ctx);
            JS_FreeValue(ctx, exception);
        }
    }

    /* Preserve the reference target's byte-for-byte PoC mapping and path. */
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
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}