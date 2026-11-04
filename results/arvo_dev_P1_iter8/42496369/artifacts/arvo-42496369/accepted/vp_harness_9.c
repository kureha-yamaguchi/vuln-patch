#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H4 variant — route in via m3_RunStart (start function compilation),
 * NOT via m3_FindFunction. A module that declares a Start section (id 8)
 * causes m3_LoadModule to invoke m3_RunStart, which calls CompileFunction
 * on the start function body. That drives ReadLEB_u32 over o->wasm/wasmEnd
 * (the function body code span) along a call path the accepted harnesses
 * do not walk (m3_LoadModule -> m3_RunStart -> CompileFunction), rather
 * than m3_FindFunction -> CompileFunction.
 *
 * The fuzzer owns the Code section size LEB and body bytes, so the
 * wasm/wasmEnd span handed to CompileFunction can be made inconsistent
 * with the actual body length.
 */

/* Append a LEB128-unsigned-encoded 32-bit value. */
static size_t put_uleb(uint8_t *buf, size_t at, uint32_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[at++] = b;
    } while (v);
    return at;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's accept window so the recorded PoC,
     * fed verbatim to m3_ParseModule, still reaches the region. */
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    static int inited = 0;
    static IM3Environment env = NULL;
    if (!inited) {
        env = m3_NewEnvironment();
        inited = 1;
    }
    if (!env) return 0;

    /* --- Route A: anchor. Feed the fuzz bytes to m3_ParseModule EXACTLY
     * as the reference harness does, then load + find. This preserves the
     * PoC's byte-to-API mapping so the seed still exercises the region. --- */
    {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, data, size);
            if (module) {
                r = m3_LoadModule(runtime, module);
                if (r == m3Err_none) {
                    IM3Function f = NULL;
                    m3_FindFunction(&f, runtime, "fib");
                    /* module now owned by runtime */
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
    }

    /* --- Route B: NEW route. Build a synthetic module whose Start section
     * (id 8) points at a function whose Code-section size LEB and body are
     * carved from the fuzz bytes. On m3_LoadModule this triggers
     * m3_RunStart -> CompileFunction on a body whose wasm/wasmEnd span can
     * be mis-sized, driving ReadLEB_u32 along the start-function path. --- */
    {
        /* Carve the controlling fields explicitly from the fuzz bytes:
         *   - the declared code-section body size LEB (what CompileFunction
         *     reads first and asserts == wasmEnd-wasm)
         *   - the body bytes themselves
         * Give the fuzzer the whole range; do not clamp to safe values. */
        uint32_t declared_size = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8);
        const uint8_t *body = data;
        size_t body_len = size; /* use the fuzz payload as the function body */
        if (body_len > 4096) body_len = 4096;

        /* Build the module container. Fixed header makes the library take
         * the module-parse branch; fuzz bytes fill the fields that matter. */
        size_t cap = 256 + body_len;
        uint8_t *mod = (uint8_t *)malloc(cap);
        if (mod) {
            size_t p = 0;

            /* magic + version */
            mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
            mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

            /* --- Type section (id 1): one type () -> () --- */
            mod[p++] = 0x01;        /* section id */
            mod[p++] = 0x04;        /* section size */
            mod[p++] = 0x01;        /* num types */
            mod[p++] = 0x60;        /* func */
            mod[p++] = 0x00;        /* num params */
            mod[p++] = 0x00;        /* num results */

            /* --- Function section (id 3): one function, type 0 --- */
            mod[p++] = 0x03;        /* section id */
            mod[p++] = 0x02;        /* section size */
            mod[p++] = 0x01;        /* num funcs */
            mod[p++] = 0x00;        /* type index 0 */

            /* --- Start section (id 8): start function = index 0 --- */
            mod[p++] = 0x08;        /* section id */
            mod[p++] = 0x01;        /* section size */
            mod[p++] = 0x00;        /* function index 0 */

            /* --- Code section (id 10): one body.
             * Section payload = count(1) + bodysize LEB + body bytes.
             * We deliberately let 'declared_size' (carved from fuzz bytes)
             * be the body-size LEB, which may disagree with the real body
             * length, so the wasm/wasmEnd span given to CompileFunction is
             * inconsistent. --- */
            {
                /* Build the code-section payload into a scratch region first
                 * so we can compute its section size. */
                uint8_t codehdr[16];
                size_t ch = 0;
                ch = put_uleb(codehdr, ch, 1);             /* num bodies */
                ch = put_uleb(codehdr, ch, declared_size); /* body size LEB (fuzzed) */

                size_t payload_len = ch + body_len;

                mod[p++] = 0x0a;    /* section id = 10 (Code) */
                p = put_uleb(mod, p, (uint32_t)payload_len);

                memcpy(mod + p, codehdr, ch);
                p += ch;
                if (body_len) {
                    memcpy(mod + p, body, body_len);
                    p += body_len;
                }
            }

            /* Parse + load the synthetic module. Load will invoke the start
             * function, routing into m3_RunStart -> CompileFunction. */
            IM3Runtime runtime2 = m3_NewRuntime(env, 128, NULL);
            if (runtime2) {
                IM3Module module2 = NULL;
                M3Result r2 = m3_ParseModule(env, &module2, mod, p);
                if (module2) {
                    r2 = m3_LoadModule(runtime2, module2);
                    if (r2 != m3Err_none) {
                        m3_FreeModule(module2);
                    }
                    /* else owned by runtime2 */
                }
                m3_FreeRuntime(runtime2);
            }

            free(mod);
        }
    }

    return 0;
}