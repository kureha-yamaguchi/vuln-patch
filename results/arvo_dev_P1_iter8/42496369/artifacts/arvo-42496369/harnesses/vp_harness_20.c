#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H8: Compile_SetLocal.
 *
 * Route: build a wasm module whose single function body ends in a
 * set_local (0x21) / tee_local (0x22) opcode with no (or a truncated)
 * index byte, so that Compile_SetLocal calls ReadLEB_u32 on o->wasm with
 * o->wasm at/near o->wasmEnd. Same unvalidated code-span assumption as the
 * PoC, reached through the set_local dispatch path.
 *
 * New route opened vs. accepted harnesses: we install a Start section so
 * that m3_LoadModule -> m3_RunStart -> CompileFunction drives the
 * compilation region, a sibling entry to the PoC's m3_FindFunction path.
 * We also fall back to m3_FindFunction with the fuzzer-chosen name.
 *
 * The container header (magic/version + section skeleton) is fixed in the
 * harness; the controlling fields (the function body bytes, the opcode and
 * its trailing LEB index bytes) are carved directly from the fuzz input so
 * libFuzzer owns the full range and can walk the code-span off its end.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;
    if (size > 128 * 1024) return 0;

    /* Carve: first byte selects the set_local-family opcode (0x20..0x22),
     * so getlocal/setlocal/teelocal all reachable; remaining bytes form the
     * function body tail (the LEB index and whatever follows). */
    uint8_t localOp = 0x20 + (data[0] % 3); /* 0x20 get, 0x21 set, 0x22 tee */

    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    /* The code-section function body: we DO NOT append a well-formed index
     * or an 'end' opcode of our own unless the fuzzer supplies it. We prefix
     * the chosen set_local-family opcode then splice the fuzz tail. This
     * leaves the code span able to end right at the opcode, forcing
     * ReadLEB_u32 to read at/over o->wasmEnd. */
    size_t funcCodeLen = 1 + bodyLen; /* opcode + tail */
    if (funcCodeLen > 0xFFFF) { funcCodeLen = 0xFFFF; bodyLen = funcCodeLen - 1; }

    /* Build a minimal module:
     *   magic + version
     *   Type section (id 1): one type () -> ()
     *   Function section (id 3): one function of type 0
     *   Start section (id 8): start = function 0   (drives m3_RunStart)
     *   Code section (id 10): one body with 0 locals + our code
     */
    uint8_t hdr[64];
    size_t h = 0;

    /* magic + version */
    hdr[h++] = 0x00; hdr[h++] = 0x61; hdr[h++] = 0x73; hdr[h++] = 0x6d;
    hdr[h++] = 0x01; hdr[h++] = 0x00; hdr[h++] = 0x00; hdr[h++] = 0x00;

    /* Type section: id=1, size=4, count=1, form=0x60, nparams=0, nresults=0 */
    hdr[h++] = 0x01; hdr[h++] = 0x04;
    hdr[h++] = 0x01; hdr[h++] = 0x60; hdr[h++] = 0x00; hdr[h++] = 0x00;

    /* Function section: id=3, size=2, count=1, typeidx=0 */
    hdr[h++] = 0x03; hdr[h++] = 0x02;
    hdr[h++] = 0x01; hdr[h++] = 0x00;

    /* Start section: id=8, size=1, funcidx=0 */
    hdr[h++] = 0x08; hdr[h++] = 0x01; hdr[h++] = 0x00;

    /* Code section header: id=10, then we need a LEB size and count.
     * For simplicity keep counts small so single-byte LEBs suffice.
     * body := localcount(0x00) + localOp + tail
     * bodyWithDecl len = 1 (localcount) + funcCodeLen
     * code entry = LEB(bodyWithDecl) + bodyWithDecl
     * section payload = count(1) + code entry
     */
    size_t bodyWithDecl = 1 + funcCodeLen;

    /* Encode bodyWithDecl as LEB u32 */
    uint8_t bdLeb[5]; size_t bdLebLen = 0;
    {
        size_t v = bodyWithDecl;
        do {
            uint8_t b = v & 0x7f; v >>= 7;
            if (v) b |= 0x80;
            bdLeb[bdLebLen++] = b;
        } while (v && bdLebLen < 5);
    }

    size_t codeEntryLen = bdLebLen + bodyWithDecl;
    size_t codePayload = 1 /*count*/ + codeEntryLen;

    uint8_t csLeb[5]; size_t csLebLen = 0;
    {
        size_t v = codePayload;
        do {
            uint8_t b = v & 0x7f; v >>= 7;
            if (v) b |= 0x80;
            csLeb[csLebLen++] = b;
        } while (v && csLebLen < 5);
    }

    size_t total = h + 1 /*id 10*/ + csLebLen + codePayload;
    uint8_t *mod = (uint8_t *) malloc(total);
    if (!mod) return 0;

    size_t p = 0;
    memcpy(mod + p, hdr, h); p += h;

    mod[p++] = 0x0a; /* code section id */
    memcpy(mod + p, csLeb, csLebLen); p += csLebLen;
    mod[p++] = 0x01; /* count = 1 */
    memcpy(mod + p, bdLeb, bdLebLen); p += bdLebLen;
    mod[p++] = 0x00; /* 0 local decls */
    mod[p++] = localOp; /* the set_local-family opcode */
    if (bodyLen) { memcpy(mod + p, body, bodyLen); p += bodyLen; }

    /* p should equal total */

    if (!g_init) { g_init = 1; }

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t) p);
            if (module) {
                /* m3_LoadModule triggers InitElements etc.; with a Start
                 * section the runtime will compile+run function 0 via
                 * m3_RunStart -> CompileFunction -> CompileBlockStatements
                 * -> Compile_SetLocal -> ReadLEB_u32 on the code span. */
                result = m3_LoadModule(runtime, module);
                if (result == 0) {
                    /* Also explicitly drive m3_RunStart as a direct route,
                     * and m3_FindFunction as the sibling compile entry. */
                    (void) m3_RunStart(module);

                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "start");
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