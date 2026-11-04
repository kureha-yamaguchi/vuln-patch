#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H5: drive Compile_ExtendedOpcode (0xfc extended opcode) from a function body.
 *
 * We synthesize a minimal valid WASM module in-harness:
 *   - magic/version
 *   - type section:   one type () -> ()
 *   - function section: one function of that type
 *   - export section:  export function 0 as "f"  (so m3_FindFunction locates it)
 *   - code section:    one body whose tail is 0xfc <subop> <fuzz-controlled immediates>
 *
 * The function body size, the FC sub-opcode byte, and the trailing immediate
 * bytes are carved directly from the fuzz input and NOT clamped, so libFuzzer
 * owns exactly the fields the root cause depends on (the LEB immediates that
 * Compile_ExtendedOpcode's sub-compiler reads over o->wasm / o->wasmEnd).
 *
 * The recorded PoC maps bytes->API via m3_ParseModule(data,size); here we keep
 * the same "bytes become the wasm body" spirit but place the fuzz bytes in the
 * code section so the compile path is reached deterministically. Mutations of
 * the PoC still flow straight into the FC opcode region.
 */

static void init_once(void)
{
    /* nothing persistent to init; environment created per-call */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void) init_once;

    if (size < 4)
        return 0;

    /* ---- carve controlling fields from the fuzz input ---- */
    /* The entire fuzz buffer becomes the function body payload (code bytes). */
    const uint8_t *body = data;
    size_t bodyLen = size;

    /* Clamp only the OUTER container size to keep executions fast; the inner
     * LEB immediate bytes themselves are untouched/unclamped. */
    if (bodyLen > 64 * 1024)
        bodyLen = 64 * 1024;

    /* ---- assemble the module ---- */
    /* Build into a heap buffer sized generously for the fixed scaffold + body. */
    size_t cap = bodyLen + 256;
    uint8_t *mod = (uint8_t *) malloc(cap);
    if (!mod)
        return 0;

    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(mod + p, header, 8); p += 8;

    /* Type section (id=1): 1 type, () -> () */
    mod[p++] = 0x01;        /* section id: type */
    mod[p++] = 0x04;        /* section size */
    mod[p++] = 0x01;        /* count: 1 */
    mod[p++] = 0x60;        /* func type */
    mod[p++] = 0x00;        /* num params */
    mod[p++] = 0x00;        /* num results */

    /* Function section (id=3): 1 function, type 0 */
    mod[p++] = 0x03;        /* section id: function */
    mod[p++] = 0x02;        /* section size */
    mod[p++] = 0x01;        /* count: 1 */
    mod[p++] = 0x00;        /* type index 0 */

    /* Export section (id=7): export func 0 as "f" */
    mod[p++] = 0x07;        /* section id: export */
    mod[p++] = 0x05;        /* section size: name(1+1) + kind(1) + idx(1) = 5 */
    mod[p++] = 0x01;        /* count: 1 */
    mod[p++] = 0x01;        /* name len: 1 */
    mod[p++] = 'f';         /* name */
    mod[p++] = 0x00;        /* export kind: func */
    mod[p++] = 0x00;        /* func index 0 */

    /*
     * Code section (id=10). We build ONE body whose declared size is the number
     * of bytes we actually place: a locals-count LEB of 0, followed by the
     * fuzz-controlled payload. The payload is expected (via mutation / seeding)
     * to contain 0xfc extended opcodes; we also inject one 0xfc prefix at the
     * front of the payload so even raw inputs reach Compile_ExtendedOpcode.
     *
     * Body layout:
     *   [locals_count = 0x00]
     *   [0xfc]                        <-- forces extended-opcode dispatch
     *   [fuzz bytes ...]              <-- sub-opcode + immediates, off wasmEnd
     *
     * We deliberately do NOT append a trailing 0x0b (end) opcode, so the FC
     * sub-compiler's ReadLEB_u32 can run right up to wasmEnd.
     */

    /* inner body content length = 1 (locals) + 1 (0xfc) + bodyLen */
    size_t innerLen = 1 + 1 + bodyLen;

    /* Encode code section with a body-count of 1 and body size as LEB (u32). */
    /* First emit section id. */
    mod[p++] = 0x0a;        /* section id: code */

    /* We'll backfill the section size after writing its contents. Reserve a
     * 5-byte LEB slot for the section size and the body size for simplicity. */

    /* Compute body-size LEB and count-LEB sizes by writing into a temp. */
    /* body count (1) is a single byte 0x01. */
    /* body size is innerLen, encoded as unsigned LEB128. */

    /* --- helper: write unsigned LEB128 inline --- */
    /* body size LEB */
    uint8_t bodySizeLeb[5];
    size_t bodySizeLebLen = 0;
    {
        uint64_t v = (uint64_t) innerLen;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            bodySizeLeb[bodySizeLebLen++] = b;
        } while (v && bodySizeLebLen < 5);
    }

    /* section content = count(1) + bodySizeLeb + innerLen */
    size_t sectionContentLen = 1 + bodySizeLebLen + innerLen;

    /* section size LEB */
    uint8_t secSizeLeb[5];
    size_t secSizeLebLen = 0;
    {
        uint64_t v = (uint64_t) sectionContentLen;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            secSizeLeb[secSizeLebLen++] = b;
        } while (v && secSizeLebLen < 5);
    }

    /* Make sure buffer is big enough for all of this. */
    size_t needed = p + secSizeLebLen + sectionContentLen + 1;
    if (needed > cap) {
        free(mod);
        return 0;
    }

    /* write section size */
    memcpy(mod + p, secSizeLeb, secSizeLebLen); p += secSizeLebLen;
    /* body count */
    mod[p++] = 0x01;
    /* body size */
    memcpy(mod + p, bodySizeLeb, bodySizeLebLen); p += bodySizeLebLen;
    /* body content */
    mod[p++] = 0x00;        /* locals count = 0 */
    mod[p++] = 0xfc;        /* extended opcode prefix */
    memcpy(mod + p, body, bodyLen); p += bodyLen;

    size_t modLen = p;

    /* ---- drive through the real API, into the compile path ---- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t) modLen);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* Primary route-in: force compilation of our function,
                       which runs CompileFunction -> CompileBlockStatements ->
                       Compile_ExtendedOpcode (0xfc) -> sub-compiler LEB reads. */
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "f");

                    /* Secondary route-in not exercised by the generic flow:
                       m3_RunStart also funnels into CompileFunction for the
                       start function if present; harmless if absent. */
                    (void) m3_RunStart(module);
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}