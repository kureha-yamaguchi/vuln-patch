#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

//
// H3: Compile_CallIndirect
//
// Route: m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
//        Compile_CallIndirect (call_indirect opcode 0x11) which reads
//        ReadLEB_u32 / ReadLEB_i7 from o->wasm against o->wasmEnd with no
//        re-check that each decode stays in-bounds.
//
// We build a minimal valid-ish wasm container in the harness, with a code
// section whose single function body ends in a call_indirect (0x11) followed
// by fuzzer-controlled LEB bytes (typeIndex + reserved), deliberately
// truncated / malformed so the cursor can walk past o->wasmEnd.
//
// The exported/looked-up function is named "f" so m3_FindFunction triggers
// compilation.
//

// Append a single byte
static size_t put_u8(uint8_t *buf, size_t off, uint8_t v) {
    buf[off] = v;
    return off + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    // We carve the function body bytes from the fuzz input directly.
    // These body bytes are spliced after a call_indirect opcode so the
    // fuzzer owns the LEB fields that Compile_CallIndirect decodes.
    //
    // Build the module into a heap buffer.
    //
    // Layout we emit:
    //   magic + version
    //   Type section (1): one type () -> ()
    //   Function section (3): one function, type 0
    //   Export section (7): export "f" as function 0   (so FindFunction works)
    //   Code section (10): one body = [locals=0][0x11 call_indirect][FUZZ...][0x0b end]
    //
    // The fuzz bytes are the call_indirect immediate stream; we deliberately
    // do NOT guarantee a valid terminator so the cursor can run off the end.

    const uint8_t *body = data;
    size_t bodyLen = size;

    // Guard: cap body so total stays sane; allow full range otherwise.
    if (bodyLen > 200*1024) bodyLen = 200*1024;

    // Compute code body contents:
    //   local decl count (1 byte: 0)
    //   call_indirect opcode (0x11)
    //   fuzz body bytes
    // We do NOT append an explicit end; let the fuzz bytes decide.
    size_t innerLen = 1 /*locals*/ + 1 /*0x11*/ + bodyLen;

    // Allocate generous buffer for the whole module.
    size_t cap = innerLen + 256;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) return 0;

    size_t off = 0;

    // magic + version
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(mod, header, 8);
    off = 8;

    // Type section: id=1, payload = count(1) type( form 0x60, params 0, results 0 )
    {
        uint8_t payload[4];
        size_t p = 0;
        p = put_u8(payload, p, 0x01); // one type
        p = put_u8(payload, p, 0x60); // func form
        p = put_u8(payload, p, 0x00); // num params
        p = put_u8(payload, p, 0x00); // num results
        off = put_u8(mod, off, 0x01);        // section id
        off = put_u8(mod, off, (uint8_t)p);  // section size
        memcpy(mod + off, payload, p);
        off += p;
    }

    // Function section: id=3, payload = count(1) typeindex(0)
    {
        uint8_t payload[2];
        size_t p = 0;
        p = put_u8(payload, p, 0x01); // one function
        p = put_u8(payload, p, 0x00); // type index 0
        off = put_u8(mod, off, 0x03);
        off = put_u8(mod, off, (uint8_t)p);
        memcpy(mod + off, payload, p);
        off += p;
    }

    // Export section: id=7, payload = count(1) name_len(1) 'f' kind(0=func) index(0)
    {
        uint8_t payload[8];
        size_t p = 0;
        p = put_u8(payload, p, 0x01); // one export
        p = put_u8(payload, p, 0x01); // name length
        p = put_u8(payload, p, 'f');  // name
        p = put_u8(payload, p, 0x00); // kind func
        p = put_u8(payload, p, 0x00); // func index
        off = put_u8(mod, off, 0x07);
        off = put_u8(mod, off, (uint8_t)p);
        memcpy(mod + off, payload, p);
        off += p;
    }

    // Code section: id=10
    //   payload = count(1) bodySize(LEB) bodyBytes
    // bodyBytes = locals(0) 0x11 call_indirect + fuzz
    {
        // bodySize may exceed 1-byte LEB; emit as a small LEB (up to 3 bytes).
        // innerLen fits easily; encode minimally.
        uint8_t sizeLeb[5];
        size_t sl = 0;
        size_t v = innerLen;
        do {
            uint8_t b = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (v) b |= 0x80;
            sizeLeb[sl++] = b;
        } while (v);

        // section payload length = count(1) + sl + innerLen
        size_t secPayload = 1 + sl + innerLen;

        // section size LEB
        uint8_t secLeb[5];
        size_t scl = 0;
        v = secPayload;
        do {
            uint8_t b = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (v) b |= 0x80;
            secLeb[scl++] = b;
        } while (v);

        // ensure capacity
        size_t need = off + 1 + scl + 1 + sl + innerLen + 8;
        if (need > cap) {
            uint8_t *n = (uint8_t *)realloc(mod, need);
            if (!n) { free(mod); return 0; }
            mod = n;
            cap = need;
        }

        off = put_u8(mod, off, 0x0a); // code section id
        memcpy(mod + off, secLeb, scl); off += scl;
        off = put_u8(mod, off, 0x01); // one body
        memcpy(mod + off, sizeLeb, sl); off += sl;
        off = put_u8(mod, off, 0x00); // local decl count 0
        off = put_u8(mod, off, 0x11); // call_indirect opcode
        memcpy(mod + off, body, bodyLen);
        off += bodyLen;
    }

    size_t modLen = off;

    // Now drive the API. New environment/runtime per call; cheap enough.
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)modLen);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    // Drive compilation of the body containing call_indirect.
                    IM3Function f = NULL;
                    m3_FindFunction(&f, runtime, "f");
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