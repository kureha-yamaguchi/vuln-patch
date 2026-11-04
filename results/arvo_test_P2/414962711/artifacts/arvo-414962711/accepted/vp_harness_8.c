#include "quickjs.h"
#include "quickjs-libc.h"
#include "fuzz/fuzz_common.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Drain and drop any pending exception so later calls start clean. */
static void drop_exception(JSContext *ctx)
{
    JSValue e = JS_GetException(ctx);
    JS_FreeValue(ctx, e);
}

/* Probe a value produced by the script through the BigInt / array
   entry points touched by the fix, with a round-trip oracle. */
static void probe_value(JSContext *ctx, JSValueConst v)
{
    int64_t i64 = 0, back = 0;
    int r;

    r = JS_IsArray(ctx, v);
    if (r < 0)
        drop_exception(ctx);

    /* JS_ToBigInt64 -> JS_ToBigInt64Free -> JS_ToBigIntFree
       (string path: JS_StringToBigIntErr / JS_StringToBigInt;
        object path: ToPrimitive, may run user code) */
    if (JS_ToBigInt64(ctx, &i64, v) < 0) {
        drop_exception(ctx);
        return;
    }

    /* Round trip: JS_NewBigInt64(x) converted back must give x. */
    JSValue b = JS_NewBigInt64(ctx, i64);
    if (!JS_IsException(b)) {
        if (JS_ToBigInt64(ctx, &back, b) == 0) {
            if (back != i64) {
                fprintf(stderr, "[oracle:bigint64-roundtrip] %lld != %lld\n",
                        (long long)i64, (long long)back);
                abort();
            }
        } else {
            drop_exception(ctx);
        }
        r = JS_IsArray(ctx, b);
        if (r < 0)
            drop_exception(ctx);
        JS_FreeValue(ctx, b);
    } else {
        drop_exception(ctx);
    }

    /* Unsigned round trip: value modulo 2^64 must be preserved. */
    uint64_t u = (uint64_t)i64;
    JSValue ub = JS_NewBigUint64(ctx, u);
    if (!JS_IsException(ub)) {
        back = 0;
        if (JS_ToBigInt64(ctx, &back, ub) == 0) {
            if ((uint64_t)back != u) {
                fprintf(stderr, "[oracle:biguint64-roundtrip] %llu != %llu\n",
                        (unsigned long long)u, (unsigned long long)(uint64_t)back);
                abort();
            }
        } else {
            drop_exception(ctx);
        }
        JS_FreeValue(ctx, ub);
    } else {
        drop_exception(ctx);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);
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
    JSValue val = JS_Eval(ctx, (const char *)null_terminated_data, size,
                          "<none>", JS_EVAL_TYPE_GLOBAL);

    if (!JS_IsException(val)) {
        js_std_loop(ctx);
        /* Drive the script's completion value through the touched
           BigInt / IsArray entry points. */
        reset_nbinterrupts();
        probe_value(ctx, val);
        JS_FreeValue(ctx, val);
    } else {
        /* Exception path: inspect the thrown value via the same APIs. */
        JSValue exc = JS_GetException(ctx);
        (void)JS_IsError(ctx, exc);
        reset_nbinterrupts();
        probe_value(ctx, exc);
        JS_FreeValue(ctx, exc);
    }

    /* Second route: treat the same bytes as JSON and probe the result. */
    reset_nbinterrupts();
    JSValue j = JS_ParseJSON(ctx, (const char *)null_terminated_data, size, "<json>");
    if (JS_IsException(j)) {
        drop_exception(ctx);
    } else {
        probe_value(ctx, j);
        JS_FreeValue(ctx, j);
    }
    free(null_terminated_data);

    js_std_free_handlers(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return 0;
}