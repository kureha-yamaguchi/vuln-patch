#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Build a minimal wasm module whose single exported function "fib" has a
   code body that ends in a memory load/store opcode with the immediate LEB
   bytes carved from the fuzz input. This drives:
     m3_FindFunction -> CompileFunction -> CompileBlockStatements
       -> Compile_Load_Store -> ReadLEB_u32 -> ReadLebUnsigned
   at the tail of a (possibly truncated) code body — the H2 sibling site. */

static size_t put_u32_leb(uint8_t *out, uint32_t v) {
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

/* memory load/store opcodes 0x28..0x3e all take two LEB immediates
   (align, offset) via Compile_Load_Store. */
static int is_mem_op(uint8_t op) {
    return op >= 0x28 && op <= 0x3e;
}

static void run_loadstore_route(const uint8_t *data, size_t size) {
    /* Carve controlling fields from the fuzz bytes:
       byte0 -> which memory opcode (final opcode of body)
       byte1 -> how many immediate bytes follow the opcode (0..N truncation)
       rest  -> the raw immediate LEB bytes (fuzzer owns them). */
    if (size < 2) return;

    uint8_t op = 0x28 + (data[0] % (0x3e - 0x28 + 1)); /* a memory load/store op */
    size_t immCount = data[1] & 0x0f;                  /* 0..15 immediate bytes */

    const uint8_t *imm = data + 2;
    size_t immAvail = size - 2;
    if (immCount > immAvail) immCount = immAvail;

    /* Build the function body:
         [local decls: 0]
         [opcode]
         [immCount immediate bytes carved from fuzz input]
       Deliberately NO trailing 'end' and possibly truncated immediates, so the
       LEB reader in Compile_Load_Store walks toward wasmEnd. */
    uint8_t body[64];
    size_t b = 0;
    body[b++] = 0x00;        /* local decl count = 0 */
    body[b++] = op;          /* the memory opcode */
    for (size_t i = 0; i < immCount && b < sizeof(body); ++i)
        body[b++] = imm[i];
    size_t bodyLen = b;

    /* Assemble the full module. */
    uint8_t mod[256];
    size_t m = 0;

    /* magic + version */
    static const uint8_t hdr[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(mod + m, hdr, 8); m += 8;

    /* Type section (1): one type () -> () */
    mod[m++] = 0x01;                 /* section id = type */
    {
        uint8_t ts[16]; size_t t = 0;
        ts[t++] = 0x01;              /* 1 type */
        ts[t++] = 0x60;             /* func */
        ts[t++] = 0x00;             /* 0 params */
        ts[t++] = 0x00;             /* 0 results */
        m += put_u32_leb(mod + m, (uint32_t)t);
        memcpy(mod + m, ts, t); m += t;
    }

    /* Function section (3): one function, type 0 */
    mod[m++] = 0x03;
    {
        uint8_t fs[8]; size_t t = 0;
        fs[t++] = 0x01;              /* 1 function */
        fs[t++] = 0x00;             /* type index 0 */
        m += put_u32_leb(mod + m, (uint32_t)t);
        memcpy(mod + m, fs, t); m += t;
    }

    /* Export section (7): export function 0 as "fib" */
    mod[m++] = 0x07;
    {
        uint8_t es[32]; size_t t = 0;
        es[t++] = 0x01;              /* 1 export */
        es[t++] = 0x03;             /* name len = 3 */
        es[t++] = 'f'; es[t++] = 'i'; es[t++] = 'b';
        es[t++] = 0x00;             /* kind = func */
        es[t++] = 0x00;             /* func index 0 */
        m += put_u32_leb(mod + m, (uint32_t)t);
        memcpy(mod + m, es, t); m += t;
    }

    /* Code section (10): one function body */
    mod[m++] = 0x0a;
    {
        uint8_t cs[128]; size_t t = 0;
        cs[t++] = 0x01;              /* 1 code entry */
        t += put_u32_leb(cs + t, (uint32_t)bodyLen);  /* body size */
        memcpy(cs + t, body, bodyLen); t += bodyLen;
        m += put_u32_leb(mod + m, (uint32_t)t);
        memcpy(mod + m, cs, t); m += t;
    }

    if (m > sizeof(mod)) return; /* paranoia */

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result r = m3_ParseModule(env, &module, mod, (uint32_t)m);
        if (module) {
            r = m3_LoadModule(runtime, module);
            if (r == m3Err_none) {
                IM3Function f = NULL;
                /* Compiles the function -> Compile_Load_Store route.
                   Do NOT call m3_RunStart or execute anything. */
                (void) m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

static void run_anchor_route(const uint8_t *data, size_t size) {
    /* Preserve the reference harness's exact byte-to-API mapping so the
       recorded PoC remains a valid seed: feed (data,size) straight in. */
    if (size < 8 || size > 256*1024) return;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, data, (uint32_t)size);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                IM3Function f = NULL;
                /* compile only; never run start / execute */
                (void) m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* New route first: drive synthesized load/store code-body through the
       H2 sibling site (Compile_Load_Store). Runs fully on the fixed build. */
    run_loadstore_route(data, size);

    /* Anchor: keep the reference harness's PoC mapping intact. */
    run_anchor_route(data, size);

    return 0;
}