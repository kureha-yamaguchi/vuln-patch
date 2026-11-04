#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H3: Compile_CallIndirect
 *
 * Route: m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *        -> call_indirect (0x11) -> Compile_CallIndirect
 *        -> ReadLEB_u32 / ReadLEB_i7 on o->wasm / o->wasmEnd -> ReadLebUnsigned
 *
 * We build a minimal valid wasm container in the harness:
 *   - type section: one type () -> ()
 *   - function section: one function of type 0
 *   - export section: export the function under name "f" (so FindFunction reaches it)
 *   - code section: one body whose statements are:
 *         0x11 (call_indirect) <fuzzer LEB bytes...> 0x0b (end)
 *
 * The LEB bytes after 0x11 are carved straight from the fuzz input and spliced
 * into the body. Compile_CallIndirect reads a u32 typeIndex and an i7 reserved
 * from o->wasm against o->wasmEnd with no re-check that each decode stays in
 * bounds — the same unchecked cursor assumption the PoC exploits, but reached
 * via the call_indirect opcode path rather than the element section.
 *
 * We DO NOT clamp the LEB payload: the fuzzer owns it and may supply truncated
 * or overlong encodings that walk the cursor past o->wasmEnd.
 */

/* little-endian unsigned LEB128 emit helper for container-structural lengths */
static size_t put_uleb(uint8_t *out, uint32_t v) {
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 64 * 1024) {
        return 0;
    }

    /* The whole fuzz input is the "operand stream" that follows the
     * call_indirect opcode inside the function body. The fuzzer thus owns the
     * typeIndex / reserved LEB fields that Compile_CallIndirect decodes. */
    const uint8_t *operands = data;
    size_t operand_len = size;

    /* --- Build the code body: 0x11 <operands...> 0x0b --- */
    /* body = call_indirect(0x11) + operands + end(0x0b) */
    size_t body_len = 1 + operand_len + 1;
    uint8_t *body = (uint8_t *)malloc(body_len);
    if (!body) return 0;
    {
        size_t p = 0;
        body[p++] = 0x11;                 /* call_indirect */
        memcpy(body + p, operands, operand_len);
        p += operand_len;
        body[p++] = 0x0b;                 /* end */
    }

    /* --- Assemble the full module --- */
    /* Upper bound on module size; generous. */
    size_t cap = body_len + 256;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) { free(body); return 0; }

    size_t m = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(mod + m, header, 8); m += 8;

    /* --- Type section (id 1) ---
     * count=1, type: 0x60 (func), numParams=0, numResults=0 */
    {
        uint8_t sec[8];
        size_t s = 0;
        sec[s++] = 0x01;   /* one type */
        sec[s++] = 0x60;   /* func */
        sec[s++] = 0x00;   /* 0 params */
        sec[s++] = 0x00;   /* 0 results */
        mod[m++] = 0x01;                       /* section id: Type */
        m += put_uleb(mod + m, (uint32_t)s);   /* section size */
        memcpy(mod + m, sec, s); m += s;
    }

    /* --- Function section (id 3) ---
     * count=1, funcTypeIndex=0 */
    {
        uint8_t sec[4];
        size_t s = 0;
        sec[s++] = 0x01;   /* one function */
        sec[s++] = 0x00;   /* type index 0 */
        mod[m++] = 0x03;                       /* section id: Function */
        m += put_uleb(mod + m, (uint32_t)s);
        memcpy(mod + m, sec, s); m += s;
    }

    /* --- Export section (id 7) ---
     * count=1, name "f" (len 1), kind=0 (func), index=0 */
    {
        uint8_t sec[8];
        size_t s = 0;
        sec[s++] = 0x01;   /* one export */
        sec[s++] = 0x01;   /* name length */
        sec[s++] = 'f';    /* name */
        sec[s++] = 0x00;   /* kind: function */
        sec[s++] = 0x00;   /* function index 0 */
        mod[m++] = 0x07;                       /* section id: Export */
        m += put_uleb(mod + m, (uint32_t)s);
        memcpy(mod + m, sec, s); m += s;
    }

    /* --- Code section (id 10) ---
     * count=1, then per-body: size, localDeclCount(0), <body bytes> */
    {
        /* code entry payload = localCount(0) + body */
        /* body already begins at call_indirect and ends with end. */
        uint8_t localdecl = 0x00;
        size_t entry_payload_len = 1 /*localdecl*/ + body_len;

        /* section payload = count(1) + uleb(entry_payload_len) + entry_payload */
        uint8_t lenbuf[8];
        size_t lenbytes = put_uleb(lenbuf, (uint32_t)entry_payload_len);

        size_t sec_payload_len = 1 /*count*/ + lenbytes + entry_payload_len;

        /* ensure capacity */
        size_t needed = m + 1 /*id*/ + 10 /*size uleb*/ + sec_payload_len;
        if (needed > cap) {
            uint8_t *nm = (uint8_t *)realloc(mod, needed);
            if (!nm) { free(mod); free(body); return 0; }
            mod = nm;
            cap = needed;
        }

        mod[m++] = 0x0a;                                  /* section id: Code */
        m += put_uleb(mod + m, (uint32_t)sec_payload_len);
        mod[m++] = 0x01;                                  /* one body */
        memcpy(mod + m, lenbuf, lenbytes); m += lenbytes; /* body size */
        mod[m++] = localdecl;                             /* 0 local decls */
        memcpy(mod + m, body, body_len); m += body_len;   /* call_indirect ... end */
    }

    free(body);

    /* --- Drive it through the public API all the way to compilation --- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)m);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* This forces CompileFunction on "f", whose body contains
                     * call_indirect with fuzzer-owned LEB operands, reaching
                     * Compile_CallIndirect -> ReadLEB_u32 -> ReadLebUnsigned. */
                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "f");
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