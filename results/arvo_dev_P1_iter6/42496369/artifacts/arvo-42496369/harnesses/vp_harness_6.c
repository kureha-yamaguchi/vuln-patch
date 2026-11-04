#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static size_t put_leb(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

/* Route 1: br_table container built in the harness, fuzzer owns targetCount + targets. */
static void run_br_table_module(const uint8_t *data, size_t size)
{
    if (size < 2) return;

    uint8_t ctrl  = data[size - 1];
    uint8_t ctrl2 = data[size - 2];

    size_t plen = size - 2;
    if (plen > 64) plen = 64;
    const uint8_t *payload = data + (size - 2 - plen);

    unsigned nblocks = ctrl & 0x3;          /* 0..3 nested scopes */
    int use_loop = (ctrl >> 2) & 1;
    int mismatch = (ctrl >> 3) & 1;          /* declare an inconsistent body size */

    uint8_t body[128];
    size_t b = 0;
    body[b++] = 0x00;                        /* no locals */
    for (unsigned i = 0; i < nblocks; ++i) {
        body[b++] = use_loop ? 0x03 : 0x02;  /* loop / block */
        body[b++] = 0x40;                    /* void */
    }
    body[b++] = 0x41; body[b++] = 0x00;      /* i32.const 0 */
    body[b++] = 0x0E;                        /* br_table */
    memcpy(body + b, payload, plen);         /* targetCount LEB + targets (fuzzed) */
    b += plen;
    for (unsigned i = 0; i < nblocks; ++i) body[b++] = 0x0B;
    body[b++] = 0x0B;                        /* end */

    uint32_t declared = (uint32_t) b;
    if (mismatch) {
        int8_t delta = (int8_t) ctrl2;
        int64_t d = (int64_t) b + delta;
        if (d < 0) d = 0;
        declared = (uint32_t) d;
    }

    static uint8_t wasm[512];
    size_t w = 0;
    const uint8_t hdr[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(wasm, hdr, 8); w = 8;

    /* type section: one func () -> () */
    wasm[w++] = 0x01; wasm[w++] = 0x04;
    wasm[w++] = 0x01; wasm[w++] = 0x60; wasm[w++] = 0x00; wasm[w++] = 0x00;
    /* function section */
    wasm[w++] = 0x03; wasm[w++] = 0x02; wasm[w++] = 0x01; wasm[w++] = 0x00;
    /* export section: "fib" func 0 */
    wasm[w++] = 0x07; wasm[w++] = 0x07;
    wasm[w++] = 0x01; wasm[w++] = 0x03; wasm[w++] = 'f'; wasm[w++] = 'i'; wasm[w++] = 'b';
    wasm[w++] = 0x00; wasm[w++] = 0x00;

    /* code section */
    uint8_t lebBody[5];
    size_t lb = put_leb(lebBody, declared);
    uint32_t secLen = (uint32_t)(1 + lb + b);
    uint8_t lebSec[5];
    size_t ls = put_leb(lebSec, secLen);
    wasm[w++] = 0x0A;
    memcpy(wasm + w, lebSec, ls); w += ls;
    wasm[w++] = 0x01;
    memcpy(wasm + w, lebBody, lb); w += lb;
    memcpy(wasm + w, body, b); w += b;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result r = m3_ParseModule(env, &module, wasm, (uint32_t) w);
        if (module) {
            r = m3_LoadModule(runtime, module);
            if (r == 0) {
                r = m3_RunStart(module);
                IM3Function f = NULL;
                r = m3_FindFunction(&f, runtime, "fib");
                (void) f;
            } else {
                m3_FreeModule(module);
            }
        }
        (void) r;
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    run_br_table_module(data, size);

    /* Route 2: anchor, same byte mapping as the reference harness. */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    result = m3_RunStart (module);
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                    (void) f;
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }
    (void) result;
    return 0;
}