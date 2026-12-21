#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

static void eval_scaffold(JSContext *ctx, const char *source)
{
    JSValue value = JS_Eval(ctx, source, strlen(source),
                            "<async-closure-scaffold>", JS_EVAL_TYPE_GLOBAL);
    if (!JS_IsException(value))
        JS_FreeValue(ctx, value);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char scaffold[2048];
    uint8_t a, b, c, mode, count;
    uint8_t *null_terminated_data;
    JSRuntime *rt;
    JSContext *ctx;
    JSValue val;
    int n;

    if (size == 0 || size > 1024 * 1024)
        return 0;

    a = data[0];
    b = size > 1 ? data[1] : 0;
    c = size > 2 ? data[2] : 0;
    mode = size > 3 ? data[3] : 0;
    count = size > 4 ? data[4] : 0;

    rt = JS_NewRuntime();
    if (!rt)
        return 0;
    ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        return 0;
    }
    test_one_input_init(rt, ctx);

    /*
     * Keep several references to captured locals while the async frame is
     * suspended. The input's full-range bytes control the captured values,
     * reference graph, and number of retained references.
     */
    n = snprintf(scaffold, sizeof(scaffold),
        "globalThis.__h2 = (() => {"
        "  let resume;"
        "  const gate = new Promise(r => { resume = r; });"
        "  const saved = [];"
        "  async function run(x, y, z, mode, count) {"
        "    let first = { value: x };"
        "    let second = { value: y };"
        "    let third = { value: z };"
        "    const readFirst = () => first;"
        "    const readSecond = () => second;"
        "    const readThird = () => third;"
        "    first.next = readSecond;"
        "    second.next = (mode & 8) ? readFirst : readThird;"
        "    third.next = readFirst;"
        "    saved.push(readFirst, readSecond, readThird);"
        "    for (let i = 0; i < count; i++)"
        "      saved.push((i & 1) ? readFirst : readSecond);"
        "    await gate;"
        "    return [readFirst(), readSecond(), readThird()];"
        "  }"
        "  const pending = run(%u, %u, %u, %u, %u);"
        "  return { resume, saved, pending };"
        "})();",
        (unsigned)a, (unsigned)b, (unsigned)c,
        (unsigned)mode, (unsigned)count);
    if (n > 0 && (size_t)n < sizeof(scaffold))
        eval_scaffold(ctx, scaffold);

    /* Preserve the reference target's exact bytes-to-JS_Eval mapping. */
    null_terminated_data = malloc(size + 1);
    if (!null_terminated_data) {
        js_std_free_handlers(rt);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        return 0;
    }
    memcpy(null_terminated_data, data, size);
    null_terminated_data[size] = 0;

    reset_nbinterrupts();
    val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                  "<none>", JS_EVAL_TYPE_GLOBAL);
    free(null_terminated_data);
    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        JS_FreeValue(ctx, val);
    }

    /* Vary collection and release around closure detachment and frame exit. */
    if (mode & 1)
        JS_RunGC(rt);
    if (mode & 0x80)
        eval_scaffold(ctx,
            "if (globalThis.__h2) globalThis.__h2.saved.length = 0");

    eval_scaffold(ctx,
        "if (globalThis.__h2) globalThis.__h2.resume()");
    if (mode & 0x40)
        JS_RunGC(rt);

    js_std_loop(ctx);

    eval_scaffold(ctx,
        "if (globalThis.__h2) globalThis.__h2.saved.length = 0");
    eval_scaffold(ctx, "globalThis.__h2 = null");
    JS_RunGC(rt);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}