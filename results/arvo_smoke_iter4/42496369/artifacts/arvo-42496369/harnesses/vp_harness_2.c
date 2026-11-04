#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H3: Compile_ExtendedOpcode route.
 *
 * Route taken (new relative to the reference harness):
 *   LLVMFuzzerTestOneInput
 *     -> m3_ParseModule / m3_LoadModule (anchors the PoC dialect)
 *     -> m3_RunStart            <-- uncovered public-ish entry; forces CompileFunction
 *     -> m3_FindFunction        <-- also drives CompileFunction
 *        -> CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode
 *
 * We build the wasm container ourselves (magic/version + type/function/code
 * sections) so the fuzzer starts inside the right dialect, and we SPLICE the
 * fuzz bytes directly into the function code body. The body is forced to begin
 * with the 0xFC extended-opcode prefix, after which the fuzzer owns the
 * sub-opcode byte and all immediate LEB bytes.  A 0xFC at/near the end of the
 * body is exactly what drives Compile_ExtendedOpcode -> Read_u8 / ReadLEB_u32
 * -> ReadLebUnsigned against o->wasmEnd with no bounds slack.
 *
 * We also still pass the raw (data,size) straight through to m3_ParseModule
 * unchanged on a SECOND pass, so the recorded PoC (which already is a full
 * module) remains a valid seed and reaches InitElements via m3_LoadModule.
 */

static void run_raw_module(IM3Environment env, const uint8_t *data, size_t size)
{
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);
    if (module) {
        result = m3_LoadModule(runtime, module);   /* reaches InitElements */
        if (result == m3Err_none) {
            /* m3_RunStart compiles the start function (uncovered entry). */
            (void) m3_RunStart(module);

            IM3Function f = NULL;
            (void) m3_FindFunction(&f, runtime, "fc");
            (void) m3_FindFunction(&f, runtime, "fib");
        } else {
            m3_FreeModule(module);
        }
    }
    m3_FreeRuntime(runtime);
}

/* Emit an unsigned LEB128 value into buf (returns bytes written). */
static size_t emit_uleb(uint8_t *buf, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[n++] = b;
    } while (v);
    return n;
}

/*
 * Build a minimal module whose single exported function "fc" has a code body
 * that starts with 0xFC followed by fuzzer-controlled bytes.
 */
static void run_synth_extended(IM3Environment env, const uint8_t *body, size_t body_len)
{
    if (!env) return;

    uint8_t mod[512];
    size_t p = 0;

    /* magic + version */
    const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    memcpy(mod + p, hdr, 8); p += 8;

    /* ---- Type section (id 1): one type () -> () ---- */
    mod[p++] = 0x01;            /* section id */
    mod[p++] = 0x04;            /* section size */
    mod[p++] = 0x01;            /* num types */
    mod[p++] = 0x60;            /* func */
    mod[p++] = 0x00;            /* 0 params */
    mod[p++] = 0x00;            /* 0 results */

    /* ---- Function section (id 3): one func, type 0 ---- */
    mod[p++] = 0x03;
    mod[p++] = 0x02;
    mod[p++] = 0x01;            /* num funcs */
    mod[p++] = 0x00;            /* type index 0 */

    /* ---- Export section (id 7): export func 0 as "fc" ---- */
    mod[p++] = 0x07;
    mod[p++] = 0x06;            /* section size */
    mod[p++] = 0x01;            /* num exports */
    mod[p++] = 0x02;            /* name len */
    mod[p++] = 'f';
    mod[p++] = 'c';
    mod[p++] = 0x00;            /* export kind: func */
    mod[p++] = 0x00;            /* func index 0 */

    /*
     * ---- Code section (id 10) ----
     * Body layout: [localdecls=0x00][0xFC][fuzz body bytes...]
     * We DO NOT append a trailing 0x0B end so that truncated extended-opcode
     * immediates run right up against wasmEnd (the controlling condition).
     */
    if (body_len > 200) body_len = 200;

    uint8_t code[256];
    size_t c = 0;
    code[c++] = 0x00;          /* local decl count */
    code[c++] = 0xFC;          /* extended opcode prefix -> Compile_ExtendedOpcode */
    if (body_len) {
        memcpy(code + c, body, body_len);
        c += body_len;
    }

    uint8_t codesec[300];
    size_t cs = 0;
    cs += emit_uleb(codesec + cs, 1);          /* num function bodies */
    cs += emit_uleb(codesec + cs, (uint32_t)c);/* body size */
    memcpy(codesec + cs, code, c);
    cs += c;

    mod[p++] = 0x0a;           /* code section id */
    p += emit_uleb(mod + p, (uint32_t)cs);
    memcpy(mod + p, codesec, cs);
    p += cs;

    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, p);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            IM3Function f = NULL;
            /* Compiles func 0 -> CompileBlockStatements -> Compile_ExtendedOpcode */
            (void) m3_FindFunction(&f, runtime, "fc");
        } else {
            m3_FreeModule(module);
        }
    }
    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /*
     * Pass 1 (new route): synthesize a well-formed container whose function
     * body starts with the 0xFC extended-opcode prefix, and let the fuzz bytes
     * drive the sub-opcode + immediate LEB reads straight into
     * Compile_ExtendedOpcode -> ReadLEB_u32 -> ReadLebUnsigned.
     */
    run_synth_extended(env, data, size);

    /*
     * Pass 2 (anchor): feed the raw bytes to the parser unchanged, keeping the
     * reference harness's bytes-to-API mapping so the recorded PoC remains a
     * valid seed and still reaches InitElements / the original crash site.
     */
    run_raw_module(env, data, size);

    m3_FreeEnvironment(env);
    return 0;
}