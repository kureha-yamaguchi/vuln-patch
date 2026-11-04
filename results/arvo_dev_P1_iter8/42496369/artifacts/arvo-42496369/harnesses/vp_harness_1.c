//
//  H2 harness: ParseSection_Type — drive ReadLEB_u32 / ReadLEB_i7 over a
//  Type section (id 0x01) whose numTypes / numArgs / numRets are large
//  relative to the actual section bytes, so the only guard (ptr < i_end)
//  is forced to walk the trusted span.  Reached via m3_ParseModule, the
//  same byte-to-API mapping as the reference harness (raw wasm bytes).
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

//
// The reference harness passes the raw fuzz bytes to m3_ParseModule as a
// wasm module.  The PoC is already a wasm module whose first bytes are the
// magic+version; so to keep that mapping valid while steering the fuzzer
// into ParseSection_Type, we build a module container in the harness:
//
//   magic + version
//   Type section (id 0x01):
//       section size (LEB, we fill it)
//       numTypes ....... fuzzer owned (carved, NOT clamped)
//       per type: form byte, numArgs LEB, arg type bytes, numRets LEB, ret bytes
//                 ....... all fuzzer owned via the raw payload
//
// The fuzzer owns the entire Type-section body, including the counts that
// ParseSection_Type trusts and feeds to ReadLEB_u32 / ReadLEB_i7.  If a
// count outruns the section bytes, the LEB readers run with only ptr<i_end.
//
// We also leave the door open to the deeper compile path: when the carved
// control byte asks for it, we additionally try m3_LoadModule + lookup so
// mutations that happen to produce a well-formed-enough module exercise
// InitElements / CompileFunction too.
//

// Minimal LEB128 unsigned encoder.
static size_t put_uleb(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    // Carve controlling fields explicitly from the head of the input.
    //  - control  : selects whether we also attempt load/find
    //  - declTypes: the numTypes value declared in the section header
    //               (handed straight to the trusted-count path; NOT clamped)
    uint8_t  control   = data[0];
    uint32_t declTypes = (uint32_t)data[1]
                       | ((uint32_t)data[2] << 8)
                       | ((uint32_t)data[3] << 16);

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    // Cap the container so we stay well under the harness size limits and
    // keep per-input work tiny.  The payload (section body bytes) is still
    // fully fuzzer-controlled, including truncation.
    if (payload_len > 64 * 1024)
        payload_len = 64 * 1024;

    // Build: magic(4) + version(4) + sectionId(1) + sectionSize(LEB<=5)
    //        + numTypes(LEB<=5) + payload
    size_t cap = 4 + 4 + 1 + 5 + 5 + payload_len + 16;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod)
        return 0;

    size_t off = 0;

    // magic
    mod[off++] = 0x00; mod[off++] = 0x61; mod[off++] = 0x73; mod[off++] = 0x6d;
    // version 1
    mod[off++] = 0x01; mod[off++] = 0x00; mod[off++] = 0x00; mod[off++] = 0x00;

    // Section id 1 == Type section
    mod[off++] = 0x01;

    // Encode numTypes into a temp so we can compute the section size.
    uint8_t ntbuf[5];
    size_t ntlen = put_uleb(ntbuf, declTypes);

    // Section payload = numTypes LEB + fuzzer payload bytes.
    uint32_t sec_size = (uint32_t)(ntlen + payload_len);

    // Section size LEB.
    off += put_uleb(mod + off, sec_size);

    // numTypes LEB (fuzzer-controlled count — the trusted value).
    memcpy(mod + off, ntbuf, ntlen);
    off += ntlen;

    // Fuzzer-owned section body (form/numArgs/numRets/type bytes), possibly
    // short relative to the declared numTypes so the LEB readers overrun the
    // section span.
    if (payload_len) {
        memcpy(mod + off, payload, payload_len);
        off += payload_len;
    }

    size_t mod_len = off;

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(mod);
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        free(mod);
        return 0;
    }

    IM3Module module = NULL;
    // The module bytes must remain valid for the module's lifetime; wasm3
    // keeps a pointer into them.  Freed only after teardown below.
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)mod_len);

    if (module) {
        // Optionally drive the parsed module deeper, so mutations that make
        // a loadable module also walk InitElements / CompileFunction.
        if (control & 0x01) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "fib");
                // module now owned by runtime; don't free it.
            } else {
                m3_FreeModule(module);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    free(mod);

    return 0;
}