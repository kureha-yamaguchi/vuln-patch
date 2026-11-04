#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H3: CompileLocals -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * Route: LLVMFuzzerTestOneInput -> m3_FindFunction -> CompileFunction ->
 *        CompileLocals -> ReadLEB_u32
 *
 * We build the module container ourselves so the library starts inside the
 * right dialect (a code section with a function body that begins a locals
 * vector but is truncated / fuzzer-controlled). CompileLocals trusts the
 * body bounds (o->wasm / o->wasmEnd) that CompileFunction set from the
 * parsed code body; a body whose locals-count / local-decl LEBs run past
 * the declared body size drives ReadLebUnsigned's `ptr < i_end` guard with
 * a stale / mis-sized bound.
 *
 * The fuzzer owns:
 *   - the declared body size LEB (first carved byte)
 *   - the entire locals-declaration payload (the remaining bytes)
 * Both are given to libFuzzer unclamped.
 */

#define MAX_MODULE (8 * 1024)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 64 * 1024)
        return 0;

    /* Carve controlling fields from the fuzz input. */
    uint8_t declaredBodySize = data[0];     /* body-size LEB byte, fuzzer-owned */
    const uint8_t *payload   = data + 1;    /* locals vector + remainder */
    size_t payloadLen        = size - 1;

    /* Cap payload so the container stays small and fast. */
    if (payloadLen > 3 * 1024)
        payloadLen = 3 * 1024;

    uint8_t mod[MAX_MODULE];
    size_t n = 0;

    /* --- wasm header: magic + version --- */
    mod[n++] = 0x00; mod[n++] = 0x61; mod[n++] = 0x73; mod[n++] = 0x6d;
    mod[n++] = 0x01; mod[n++] = 0x00; mod[n++] = 0x00; mod[n++] = 0x00;

    /* --- Type section (id 1): one type "() -> ()" --- */
    mod[n++] = 0x01;        /* section id: type */
    mod[n++] = 0x04;        /* section size */
    mod[n++] = 0x01;        /* count: 1 type */
    mod[n++] = 0x60;        /* func */
    mod[n++] = 0x00;        /* 0 params */
    mod[n++] = 0x00;        /* 0 results */

    /* --- Function section (id 3): one function using type 0 --- */
    mod[n++] = 0x03;        /* section id: function */
    mod[n++] = 0x02;        /* section size */
    mod[n++] = 0x01;        /* count: 1 function */
    mod[n++] = 0x00;        /* type index 0 */

    /* --- Export section (id 7): export function 0 as "fib" --- */
    mod[n++] = 0x07;        /* section id: export */
    mod[n++] = 0x07;        /* section size */
    mod[n++] = 0x01;        /* count: 1 export */
    mod[n++] = 0x03;        /* name length: 3 */
    mod[n++] = 'f'; mod[n++] = 'i'; mod[n++] = 'b';
    mod[n++] = 0x00;        /* export kind: func */
    mod[n++] = 0x00;        /* func index 0 */

    /*
     * --- Code section (id 10) ---
     *
     * The code section payload is:
     *   count=1
     *   body:
     *     bodySize  (fuzzer-owned LEB, 1 byte)
     *     <payload> (fuzzer-owned: begins the locals vector)
     *
     * The declared bodySize is intentionally NOT recomputed to match the
     * actual payload length — the fuzzer controls it, so the parser's
     * notion of where the body ends (wasmEnd) can disagree with the real
     * tail, which is exactly the stale/mis-sized bound condition the LEB
     * readers assume cannot happen.
     *
     * The code-section header size itself is computed correctly so parsing
     * reaches the body dispatch; the *body-internal* bounds are the fuzzed
     * surface.
     */
    {
        /* body = bodySizeByte + payload */
        size_t bodyLen = 1 + payloadLen;

        /* code section payload = count(1) + bodyLen */
        size_t codePayload = 1 + bodyLen;

        /* We need codePayload to fit a single-byte section size LEB to keep
         * the container simple; cap accordingly. */
        if (codePayload > 0x7f) {
            size_t over = codePayload - 0x7f;
            if (over > payloadLen)
                return 0;
            payloadLen -= over;
            bodyLen = 1 + payloadLen;
            codePayload = 1 + bodyLen;
        }

        if (n + 2 + codePayload > MAX_MODULE)
            return 0;

        mod[n++] = 0x0a;                    /* section id: code */
        mod[n++] = (uint8_t)codePayload;    /* section size (correct) */
        mod[n++] = 0x01;                    /* count: 1 body */
        mod[n++] = declaredBodySize;        /* body size LEB — fuzzer-owned */

        for (size_t i = 0; i < payloadLen; ++i)
            mod[n++] = payload[i];
    }

    /* --- Drive the real public API --- */
    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, mod, (uint32_t) n);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /* Trigger lazy compilation -> CompileFunction -> CompileLocals. */
            IM3Function f = NULL;
            m3_FindFunction (&f, runtime, "fib");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}