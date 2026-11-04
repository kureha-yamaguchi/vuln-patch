#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H2: ReadLEB_u32 via the function-body compile path.
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> m3_ParseModule / m3_LoadModule
 *          -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *          -> Compile_GetLocal / Compile_Branch -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * We synthesise a minimal valid module whose single exported function
 * ("f") has a code body that ends right after a local.get (0x20) or br (0x0c)
 * opcode. These opcodes read a LEB u32 immediate via ReadLEB_u32 over
 * o->wasm..o->wasmEnd. By letting the fuzzer own the trailing opcode byte and
 * the body length, the body can end exactly at the opcode, so ReadLebUnsigned
 * must read the immediate with zero bytes of slack -- the same unchecked
 * ptr<i_end contract the crash exercised, but through a different opcode than
 * 0xfc.
 *
 * The reference harness maps (data,size) straight into m3_ParseModule. We keep
 * that mapping as a fallback: if the carved container turns out not to parse we
 * still feed the raw bytes, so the recorded PoC remains a valid seed.
 */

static void run_module(IM3Environment env, const uint8_t *wasm, size_t len)
{
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, wasm, (uint32_t)len);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            IM3Function f = NULL;
            /* Compiles the function body -> drives the LEB immediate reads. */
            (void)m3_FindFunction(&f, runtime, "f");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
}

static void emit_u8(uint8_t **p, uint8_t v)  { *(*p)++ = v; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static IM3Environment env = NULL;
    if (!env) {
        env = m3_NewEnvironment();
        if (!env)
            return 0;
    }

    if (size < 2 || size > 256 * 1024)
        return 0;

    /*
     * Carve the controlling fields:
     *   byte[0] -> which trailing opcode (selects local.get vs br family)
     *   byte[1] -> number of body "immediate" bytes to actually include (0..)
     * remainder -> raw immediate / extra body bytes spliced after the opcode.
     *
     * The opcode is deliberately placed so the fuzzer can shrink the body to
     * end immediately after it, leaving ReadLEB_u32 no bytes.
     */
    uint8_t sel     = data[0];
    uint8_t imm_len = data[1];
    const uint8_t *tail = data + 2;
    size_t tail_len = size - 2;

    if (imm_len > tail_len)
        imm_len = (uint8_t)tail_len;

    /* choose a trailing opcode that reads a LEB u32 immediate */
    uint8_t trailing;
    switch (sel & 0x03) {
        case 0: trailing = 0x20; break; /* local.get */
        case 1: trailing = 0x0c; break; /* br        */
        case 2: trailing = 0x21; break; /* local.set */
        default: trailing = 0x22; break; /* local.tee */
    }

    /* ---- build the module container in-harness ---- */
    uint8_t buf[1024];
    uint8_t *p = buf;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(p, hdr, 8); p += 8;

    /* Type section (id 1): one type () -> () */
    emit_u8(&p, 0x01);        /* section id */
    emit_u8(&p, 0x04);        /* section size */
    emit_u8(&p, 0x01);        /* num types */
    emit_u8(&p, 0x60);        /* func */
    emit_u8(&p, 0x00);        /* num params */
    emit_u8(&p, 0x00);        /* num results */

    /* Function section (id 3): one function, type 0 */
    emit_u8(&p, 0x03);
    emit_u8(&p, 0x02);
    emit_u8(&p, 0x01);        /* num functions */
    emit_u8(&p, 0x00);        /* type index 0 */

    /* Export section (id 7): export func 0 as "f" */
    emit_u8(&p, 0x07);
    emit_u8(&p, 0x05);        /* section size */
    emit_u8(&p, 0x01);        /* num exports */
    emit_u8(&p, 0x01);        /* name len */
    emit_u8(&p, 'f');
    emit_u8(&p, 0x00);        /* export kind: func */
    emit_u8(&p, 0x00);        /* func index 0 */

    /*
     * Code section (id 10). We construct the body:
     *   locals vector: 0
     *   <imm_len bytes of fuzzer-controlled immediate> (may be 0)
     *   trailing opcode (local.get / br / ...)
     *   [fuzzer tail may be truncated -> opcode at very end => no LEB slack]
     *
     * Note: we intentionally do NOT append an 'end' (0x0b) opcode. The point
     * is to let the function body end right after the immediate-reading opcode
     * so ReadLEB_u32 reads with zero/short slack. The fuzzer owns imm_len and
     * the tail bytes, so it can shrink the immediate to violate the bounds
     * assumption rather than reaching a clean end.
     */

    /* body content assembled in a temp region first, so we can size it */
    uint8_t body[640];
    uint8_t *b = body;

    emit_u8(&b, 0x00);        /* local decl count = 0 */

    /* splice fuzzer immediate/extra bytes before the trailing opcode */
    for (uint8_t i = 0; i < imm_len && (size_t)(b - body) < sizeof(body) - 2; ++i)
        emit_u8(&b, tail[i]);

    /* trailing immediate-reading opcode, placed last => minimal LEB slack */
    emit_u8(&b, trailing);

    size_t body_len = (size_t)(b - body);
    if (body_len > 0x7f)
        body_len = 0x7f; /* keep the LEB-encoded size a single byte */

    /* code section: size = 1 (count) + 1 (body size byte) + body_len */
    size_t sec_payload = 1 + 1 + body_len;
    if (sec_payload > 0x7f)
        sec_payload = 0x7f;

    emit_u8(&p, 0x0a);                 /* section id: code */
    emit_u8(&p, (uint8_t)sec_payload); /* section size */
    emit_u8(&p, 0x01);                 /* num function bodies */
    emit_u8(&p, (uint8_t)body_len);    /* body size */
    memcpy(p, body, body_len);
    p += body_len;

    size_t mod_len = (size_t)(p - buf);

    /* Drive the synthesised, opcode-ending module through the compile path. */
    run_module(env, buf, mod_len);

    /*
     * Also drive the raw fuzz bytes verbatim (reference-harness mapping), so
     * the recorded PoC remains a direct seed for the original route and the
     * fuzzer can mutate toward either dialect.
     */
    if (size >= 8)
        run_module(env, data, size);

    return 0;
}