#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H1: InitElements.
 *
 * Route: build a wasm container IN THE HARNESS whose element section (id 0x09)
 * has a non-zero segment count, then splice the fuzz bytes into the element
 * section body. m3_LoadModule -> InitElements then walks elementSection against
 * elementSectionEnd, ReadLEB_u32'ing index/numElements/functionIndex from a
 * range the harness lets the fuzzer make inconsistent. This is the LoadModule
 * entry into the crash region, distinct from the FindFunction route.
 *
 * We assemble a minimal-but-valid module scaffold (magic/version + type +
 * function + table + code sections) and append an element section built from
 * the fuzz payload, so the fuzzer starts "inside the right dialect" and only
 * has to mutate the element-section fields that drive InitElements.
 *
 * The anchored PoC is still a valid seed: it is itself a full wasm module with
 * an element section, and m3_ParseModule/m3_LoadModule accept it directly.
 * We first attempt to load the raw fuzz bytes (the PoC path), then build and
 * load the synthetic element-heavy container as the new route. Either load
 * drives InitElements.
 */

static void try_load(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, len);
        if (module) {
            /* InitElements is invoked from inside m3_LoadModule. */
            result = m3_LoadModule(runtime, module);
            if (result != m3Err_none) {
                /* runtime did not take ownership on failure */
                m3_FreeModule(module);
            }
            /* on success the runtime owns the module; do not free it */
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

/* append a LEB-free literal byte */
static size_t put(uint8_t *out, size_t pos, uint8_t b)
{
    out[pos] = b;
    return pos + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* ---- Route A (anchor): drive the raw fuzz bytes through LoadModule ---- */
    try_load(data, size);

    /* ---- Route B (new): synthetic element-section container ---- */
    /*
     * Scaffold:
     *   \0asm 01 00 00 00
     *   type   (01): 1 type, () -> ()
     *   func   (03): 1 function, type 0
     *   table  (04): 1 table, funcref, min=1
     *   code   (0a): 1 body: empty locals + end (0b)
     *   elem   (09): <count> <fuzz payload...>
     *
     * The element section body after the count is taken verbatim from the fuzz
     * input, so the segment count and the LEB index/numElements/functionIndex
     * fields can be made arbitrarily inconsistent with the actual body length.
     */

    /* carve the element segment count from the first fuzz byte, unclamped */
    uint8_t seg_count = data[0];

    /* payload that fills the element segment bodies */
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    size_t cap = 64 + payload_len + 16;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod)
        return 0;

    size_t p = 0;

    /* magic + version */
    p = put(mod, p, 0x00); p = put(mod, p, 0x61); p = put(mod, p, 0x73); p = put(mod, p, 0x6d);
    p = put(mod, p, 0x01); p = put(mod, p, 0x00); p = put(mod, p, 0x00); p = put(mod, p, 0x00);

    /* type section: id=1, size=4, count=1, form=0x60, 0 params, 0 results */
    p = put(mod, p, 0x01); p = put(mod, p, 0x04);
    p = put(mod, p, 0x01); p = put(mod, p, 0x60); p = put(mod, p, 0x00); p = put(mod, p, 0x00);

    /* function section: id=3, size=2, count=1, type index 0 */
    p = put(mod, p, 0x03); p = put(mod, p, 0x02);
    p = put(mod, p, 0x01); p = put(mod, p, 0x00);

    /* table section: id=4, size=4, count=1, elemtype=0x70 funcref, flags=0x00, min=1 */
    p = put(mod, p, 0x04); p = put(mod, p, 0x04);
    p = put(mod, p, 0x01); p = put(mod, p, 0x70); p = put(mod, p, 0x00); p = put(mod, p, 0x01);

    /* code section: id=10, size=4, count=1, body-size=2, local-decl-count=0, end(0x0b) */
    p = put(mod, p, 0x0a); p = put(mod, p, 0x04);
    p = put(mod, p, 0x01); p = put(mod, p, 0x02); p = put(mod, p, 0x00); p = put(mod, p, 0x0b);

    /* element section: id=9, size, then count + fuzz-controlled bodies.
     * Keep the declared section size honest (count byte + payload) so parse
     * accepts the section boundary, but let the INTERNAL count/index/body LEBs
     * (from the payload) be inconsistent — that is exactly what InitElements
     * trusts and ReadLebUnsigned dereferences out of bounds on.
     */
    {
        size_t elem_body = 1 + payload_len;      /* count byte + payload */
        if (elem_body > 0x7f) {
            /* clamp payload so the single-byte LEB section size stays valid;
             * still leaves ample room for inconsistent internal counts */
            payload_len = 0x7f - 1;
            elem_body = 1 + payload_len;
        }
        p = put(mod, p, 0x09);                   /* section id */
        p = put(mod, p, (uint8_t)(elem_body));   /* section size (LEB, <=0x7f) */
        p = put(mod, p, seg_count);              /* segment count (fuzzed, unclamped) */
        memcpy(mod + p, payload, payload_len);
        p += payload_len;
    }

    try_load(mod, p);

    free(mod);
    return 0;
}