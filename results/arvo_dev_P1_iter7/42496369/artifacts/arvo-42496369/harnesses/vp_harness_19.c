#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H2: Compile_Load_Store sibling route.
 *
 * Route: LLVMFuzzerTestOneInput
 *        -> m3_ParseModule / m3_LoadModule
 *        -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *        -> (*opinfo->compiler)(o, opcode)  with a memory load/store opcode
 *        -> Compile_Load_Store -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * We build a minimal, valid-header WASM module in the harness: a single type
 * "() -> ()" and a single function whose code body is controlled by the fuzzer.
 * The fuzzer owns the trailing opcode + LEB immediates, so a load/store opcode
 * placed at the very tail of a truncated body drives Compile_Load_Store into
 * reading alignHint / memoryOffset LEBs from o->wasm at (or past) o->wasmEnd.
 *
 * We seed the body with a memory-op byte so mutation starts "inside the right
 * dialect" (reaching Compile_Load_Store), but the fuzzer controls the actual
 * opcode/immediate bytes and the body length (never clamped to a safe value).
 */

static void write_leb_u32 (uint8_t *buf, size_t *pos, uint32_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[(*pos)++] = b;
    } while (v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least one byte of fuzzer-controlled code-body tail. */
    if (size < 1 || size > 256 * 1024)
        return 0;

    /*
     * The fuzz payload is the raw function code body content (locals decl +
     * instructions). We prepend a 0x00 "no local groups" byte so the compiler
     * reaches CompileBlockStatements quickly, then splice the fuzz bytes as the
     * instruction stream. The fuzzer thus owns opcode selection and immediates.
     *
     * We also ensure the body carries at least one memory-op opcode early so
     * the seed reaches Compile_Load_Store; mutations diverge from there.
     */

    /* ---- assemble the function body ---- */
    /* body = [local decl count = 0][fuzz bytes...] */
    size_t bodyLen = 1 + size;
    uint8_t *body = (uint8_t *) malloc (bodyLen);
    if (!body)
        return 0;
    body[0] = 0x00;                 /* 0 local declaration groups */
    memcpy (body + 1, data, size);

    /*
     * Carve one byte from the input to decide whether to force a memory-op
     * opcode as the FINAL byte of the body (the exact condition that reaches
     * Compile_Load_Store with o->wasm at the tail). We don't clamp it to a
     * "safe" value: the opcode and the absence/presence of following immediate
     * bytes are what we are testing.
     */
    if ((data[0] & 0x01) == 0) {
        /* i32.load family opcodes are 0x28..0x3E. Pick one from a fuzz byte. */
        uint8_t sel = data[size - 1];
        uint8_t memop = 0x28 + (sel % (0x3E - 0x28 + 1)); /* 0x28..0x3E */
        body[bodyLen - 1] = memop;   /* load/store opcode as last body byte */
    }

    /* ---- assemble the WASM module container ---- */
    /* Rough upper bound for all section framing. */
    uint8_t *mod = (uint8_t *) malloc (bodyLen + 128);
    if (!mod) {
        free (body);
        return 0;
    }

    size_t p = 0;

    /* magic + version */
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

    /* Type section (id=1): one type "() -> ()" */
    mod[p++] = 0x01;        /* section id: type */
    mod[p++] = 0x04;        /* section len */
    mod[p++] = 0x01;        /* count = 1 */
    mod[p++] = 0x60;        /* func form */
    mod[p++] = 0x00;        /* param count = 0 */
    mod[p++] = 0x00;        /* result count = 0 */

    /* Memory section (id=5): one memory with min 1, so memory ops validate. */
    mod[p++] = 0x05;        /* section id: memory */
    mod[p++] = 0x03;        /* section len */
    mod[p++] = 0x01;        /* count = 1 */
    mod[p++] = 0x00;        /* flags: min only */
    mod[p++] = 0x01;        /* min pages = 1 */

    /* Function section (id=3): one function, type index 0 */
    mod[p++] = 0x03;        /* section id: function */
    mod[p++] = 0x02;        /* section len */
    mod[p++] = 0x01;        /* count = 1 */
    mod[p++] = 0x00;        /* type index 0 */

    /* Export section (id=7): export function 0 as "fib" (matches FindFunction) */
    mod[p++] = 0x07;        /* section id: export */
    mod[p++] = 0x07;        /* section len */
    mod[p++] = 0x01;        /* count = 1 */
    mod[p++] = 0x03;        /* name len = 3 */
    mod[p++] = 'f'; mod[p++] = 'i'; mod[p++] = 'b';
    mod[p++] = 0x00;        /* export kind: func */
    mod[p++] = 0x00;        /* func index 0 */

    /* Code section (id=10) */
    mod[p++] = 0x0a;        /* section id: code */

    /* code section payload: count(1) + sizeLEB + body */
    uint8_t sizeLeb[5];
    size_t sizeLebLen = 0;
    write_leb_u32 (sizeLeb, &sizeLebLen, (uint32_t) bodyLen);

    size_t codePayload = 1 /*count*/ + sizeLebLen + bodyLen;

    /* code section length LEB */
    size_t lenPos = p;
    write_leb_u32 (mod, &p, (uint32_t) codePayload);
    (void) lenPos;

    mod[p++] = 0x01;        /* function body count = 1 */
    memcpy (mod + p, sizeLeb, sizeLebLen);
    p += sizeLebLen;
    memcpy (mod + p, body, bodyLen);
    p += bodyLen;

    size_t modLen = p;

    /* ---- drive the real API ---- */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, mod, (uint32_t) modLen);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == m3Err_none) {
                    IM3Function f = NULL;
                    /* This triggers CompileFunction -> CompileBlockStatements
                     * -> Compile_Load_Store for memory opcodes. */
                    (void) m3_FindFunction (&f, runtime, "fib");
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    free (mod);
    free (body);
    return 0;
}