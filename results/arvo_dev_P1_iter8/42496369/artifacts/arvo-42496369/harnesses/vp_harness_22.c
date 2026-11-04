#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* Build a minimal wasm module whose Element section (id 9) forces
 * InitElements -> EvaluateExpression over a fuzzer-controlled, possibly
 * truncated init-expression span. The fuzzer owns the init-expr bytes and
 * the declared segment count, so mutation can drive the span off the end. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;
    if (size > 256*1024) return 0;

    /* Carve controlling fields from the fuzz input. */
    uint8_t numSegs   = data[0];          /* numElementSegments declared */
    uint8_t segIndex  = data[1];          /* table index (0 = take EvaluateExpression branch) */
    size_t  exprLen   = data[2];          /* length of fuzzer-owned init-expr/body payload */
    const uint8_t *payload = data + 3;
    size_t avail = size - 3;
    if (exprLen > avail) exprLen = avail;

    /* Assemble the module in-memory. */
    uint8_t buf[512 * 1024];
    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(buf + p, header, 8); p += 8;

    /* Type section (id 1): one empty func type () -> () */
    buf[p++] = 0x01;        /* section id */
    buf[p++] = 0x04;        /* section size */
    buf[p++] = 0x01;        /* num types */
    buf[p++] = 0x60;        /* func */
    buf[p++] = 0x00;        /* num params */
    buf[p++] = 0x00;        /* num results */

    /* Function section (id 3): one function using type 0 */
    buf[p++] = 0x03;
    buf[p++] = 0x02;
    buf[p++] = 0x01;        /* num functions */
    buf[p++] = 0x00;        /* type index 0 */

    /* Table section (id 4): one funcref table, min 1 */
    buf[p++] = 0x04;
    buf[p++] = 0x04;
    buf[p++] = 0x01;        /* num tables */
    buf[p++] = 0x70;        /* funcref */
    buf[p++] = 0x00;        /* flags: min only */
    buf[p++] = 0x01;        /* min 1 */

    /* Element section (id 9): fuzzer-controlled.
     * Layout we emit:
     *   numElementSegments (LEB, fuzzer byte)
     *   segment index      (LEB, fuzzer byte)  -- 0 => EvaluateExpression path
     *   <fuzzer payload>   -- the init-expr offset + numElements + indices,
     *                         deliberately truncatable so the LEB readers in
     *                         EvaluateExpression / InitElements walk the span.
     */
    {
        size_t szpos;
        buf[p++] = 0x09;            /* section id */
        szpos = p;                  /* reserve 1 byte for section size */
        p++;

        size_t body_start = p;
        buf[p++] = numSegs;         /* numElementSegments (raw, fuzzer owned) */
        buf[p++] = segIndex;        /* first segment's table index */
        if (exprLen > 0 && (p + exprLen) < sizeof(buf)) {
            memcpy(buf + p, payload, exprLen);
            p += exprLen;
        }
        size_t body_len = p - body_start;
        if (body_len > 0x7f) body_len = 0x7f;   /* keep single-byte LEB */
        buf[szpos] = (uint8_t) body_len;
    }

    /* Code section (id 10): one function body: just "end" (0x0b). */
    buf[p++] = 0x0a;        /* section id */
    buf[p++] = 0x04;        /* section size */
    buf[p++] = 0x01;        /* num function bodies */
    buf[p++] = 0x02;        /* body size */
    buf[p++] = 0x00;        /* num locals */
    buf[p++] = 0x0b;        /* end */

    size_t modSize = p;

    /* Drive the real API. */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, modSize);
        if (module) {
            /* This is the H9 route: LoadModule links data/elements, invoking
             * InitElements -> EvaluateExpression over the element span. */
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                /* New route: exercise m3_RunStart (not covered by the set).
                 * Harmless if there is no start function. */
                (void) m3_RunStart(module);

                /* Also keep the compile path reachable for extra coverage. */
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}