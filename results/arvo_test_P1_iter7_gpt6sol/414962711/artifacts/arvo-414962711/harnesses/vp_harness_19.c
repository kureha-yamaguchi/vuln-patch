#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "(()=>{const x=\"";
    static const char suffix[] =
        "\";const g=(function*(){const v=yield x;yield v;"
        "yield x.length;})();g.next();g.next(x.charCodeAt(0));"
        "return g;})()";
    static const char hex[] = "0123456789abcdef";

    if (size == 0 || size > (SIZE_MAX - sizeof(prefix) - sizeof(suffix)) / 4)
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
    reset_nbinterrupts();

    /*
     * Make a generator capture fuzz-controlled bytes, suspend it, then
     * release it outside GC. Escaping is confined to this separate
     * scaffold; the anchored evaluation below receives the original bytes.
     */
    size_t scaffold_len = (sizeof(prefix) - 1) + size * 4 +
                          (sizeof(suffix) - 1);
    char *scaffold = malloc(scaffold_len + 1);
    if (scaffold) {
        char *p = scaffold;
        memcpy(p, prefix, sizeof(prefix) - 1);
        p += sizeof(prefix) - 1;
        for (size_t i = 0; i < size; i++) {
            *p++ = '\\';
            *p++ = 'x';
            *p++ = hex[data[i] >> 4];
            *p++ = hex[data[i] & 15];
        }
        memcpy(p, suffix, sizeof(suffix));

        JSValue generator = JS_Eval(ctx, scaffold, scaffold_len,
                                    "<suspended-generator>",
                                    JS_EVAL_TYPE_GLOBAL);
        free(scaffold);
        if (JS_IsException(generator)) {
            JSValue exception = JS_GetException(ctx);
            JS_FreeValueRT(rt, exception);
        } else {
            JS_FreeValueRT(rt, generator);
        }
    }

    /* Preserve the reference target's PoC-to-JS_Eval mapping. */
    char *source = malloc(size + 1);
    if (source) {
        memcpy(source, data, size);
        source[size] = 0;
        JSValue val = JS_Eval(ctx, source, size, "<none>",
                              JS_EVAL_TYPE_GLOBAL);
        free(source);
        if (!JS_IsException(val)) {
            js_std_loop(ctx);
            JS_FreeValue(ctx, val);
        }
    }

    JS_RunGC(rt);
    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}