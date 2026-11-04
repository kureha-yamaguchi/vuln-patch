#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ---- Anchor: drive the raw PoC bytes exactly as the reference harness does ---- */
static void run_anchor(const uint8_t *data, size_t size)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, data, size);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                result = m3_FindFunction (&f, runtime, "fib");
                (void) f;
            } else {
                m3_FreeModule (module);
            }
        }
        (void) result;
        m3_FreeRuntime (runtime);
    }
    m3_FreeEnvironment (env);
}

/* ---- Exploration route H10: a module whose Function section declares more
   entries than there are bytes present. This drives ParseSection_Function ->
   ReadLEB_u32 -> ReadLebUnsigned over a cursor that the count walks past the
   section/module end. The numFunctions LEB and the trailing index bytes are
   carved from the fuzz input so libFuzzer owns the controlling fields. ---- */
static void run_function_section_variant(const uint8_t *data, size_t size)
{
    /* We need at least a few bytes to steer the count + body. */
    if (size < 6)
        return;

    /* Carve a 5-byte LEB numFunctions directly from the fuzz input.
       5 bytes * 7 bits = up to 35 bits -> can exceed 32 (lebOverflow path)
       or declare a huge count the body cannot satisfy.  We do NOT clamp. */
    uint8_t leb[5];
    leb[0] = (uint8_t)(data[0] | 0x80);
    leb[1] = (uint8_t)(data[1] | 0x80);
    leb[2] = (uint8_t)(data[2] | 0x80);
    leb[3] = (uint8_t)(data[3] | 0x80);
    leb[4] = (uint8_t)(data[4] & 0x7f);   /* terminator: top bit clear */

    /* The remaining fuzz bytes become the (truncated) index list body. */
    const uint8_t *body = data + 5;
    size_t bodyLen = size - 5;
    if (bodyLen > 64)
        bodyLen = 64;  /* keep per-input work small/fast */

    /* Build: 8-byte header + Function section (id 0x03) with a LEB section
       size, then [numFunctions LEB][truncated index bytes]. The section size
       field intentionally describes more payload than remains, so the parser's
       i_end for the section is derived from an inconsistent length, and the
       numFunctions loop reads past it. */
    uint8_t mod[128];
    size_t n = 0;

    /* WASM magic + version */
    mod[n++] = 0x00; mod[n++] = 0x61; mod[n++] = 0x73; mod[n++] = 0x6d;
    mod[n++] = 0x01; mod[n++] = 0x00; mod[n++] = 0x00; mod[n++] = 0x00;

    /* Function section id */
    mod[n++] = 0x03;

    /* Section payload = numFunctions LEB (5 bytes) + body bytes */
    size_t payloadLen = 5 + bodyLen;

    /* Section size as single-byte LEB when it fits; this deliberately may be
       larger than what we actually append in some cases via the carved count,
       but here we encode the honest payload length so the section branch is
       taken and the oversized count does the walking. */
    if (payloadLen < 0x80) {
        mod[n++] = (uint8_t)payloadLen;
    } else {
        mod[n++] = (uint8_t)((payloadLen & 0x7f) | 0x80);
        mod[n++] = (uint8_t)(payloadLen >> 7);
    }

    /* numFunctions LEB */
    memcpy(mod + n, leb, 5);
    n += 5;

    /* truncated index list */
    if (bodyLen) {
        memcpy(mod + n, body, bodyLen);
        n += bodyLen;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, mod, n);

    if (module && result == m3Err_none) {
        /* Parsed cleanly: take it through load/find too so the function
           bodies (if any) and element init are exercised on this variant. */
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            M3Result lr = m3_LoadModule (runtime, module);
            if (lr == m3Err_none) {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "main");
            } else {
                m3_FreeModule (module);
            }
            m3_FreeRuntime (runtime);
        } else {
            m3_FreeModule (module);
        }
    } else if (module) {
        m3_FreeModule (module);
    }

    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    /* New route first: parse a Function-section module whose declared count
       is carved from the fuzz bytes and may far exceed the bytes present.
       This exercises ParseSection_Function (m3_parse.c), a count-trust
       sibling of InitElements not reached by the accepted harnesses. */
    run_function_section_variant(data, size);

    /* Anchor: feed the raw PoC bytes through the reference byte->API mapping,
       so the recorded PoC still reaches its known site on the vulnerable
       build and the fuzzer keeps a valid seed. */
    run_anchor(data, size);

    return 0;
}