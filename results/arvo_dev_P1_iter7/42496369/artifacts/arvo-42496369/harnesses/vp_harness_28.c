#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Append helpers for building a tiny wasm module in-place. */
static size_t put(uint8_t *buf, size_t pos, uint8_t b) {
    buf[pos] = b;
    return pos + 1;
}

/*
 * H3: Compile_BranchTable.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule/m3_LoadModule ->
 *        m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
 *        Compile_BranchTable (via br_table opcode 0x0E).
 *
 * Compile_BranchTable reads targetCount via ReadLEB_u32 from o->wasm/o->wasmEnd,
 * then loops (targetCount+1) times reading a target LEB each iteration -- with
 * no re-check that o->wasm < o->wasmEnd beyond ReadLebUnsigned's own loop.
 * A large/truncated targetCount drives repeated unguarded LEB reads at the tail
 * of the code body, exactly the assumption that crashes inside ReadLebUnsigned.
 *
 * We carve targetCount's LEB bytes and the (short) run of target LEB bytes
 * straight from the fuzz input, give libFuzzer the whole range, and splice them
 * into a synthetic code body whose function is named "fib" so m3_FindFunction
 * compiles it.
 */

static int run_branchtable_route(const uint8_t *data, size_t size) {
    /* We need a handful of bytes for the br_table immediates. */
    if (size < 4) return 0;

    /* The fuzzer owns the targetCount LEB and the target entries.
       Take up to 8 bytes as the "immediate payload" spliced after br_table. */
    size_t immLen = size;
    if (immLen > 8) immLen = 8;
    const uint8_t *imm = data;

    uint8_t mod[256];
    size_t p = 0;

    /* ---- wasm header ---- */
    p = put(mod, p, 0x00); p = put(mod, p, 0x61); p = put(mod, p, 0x73); p = put(mod, p, 0x6d);
    p = put(mod, p, 0x01); p = put(mod, p, 0x00); p = put(mod, p, 0x00); p = put(mod, p, 0x00);

    /* ---- type section: one type () -> () ---- */
    p = put(mod, p, 0x01);          /* section id: type */
    p = put(mod, p, 0x04);          /* section len */
    p = put(mod, p, 0x01);          /* count */
    p = put(mod, p, 0x60);          /* func form */
    p = put(mod, p, 0x00);          /* num params */
    p = put(mod, p, 0x00);          /* num results */

    /* ---- function section: one function, type 0 ---- */
    p = put(mod, p, 0x03);
    p = put(mod, p, 0x02);
    p = put(mod, p, 0x01);          /* count */
    p = put(mod, p, 0x00);          /* type idx */

    /* ---- export section: export func 0 as "fib" ---- */
    p = put(mod, p, 0x07);
    p = put(mod, p, 0x07);          /* section len */
    p = put(mod, p, 0x01);          /* count */
    p = put(mod, p, 0x03);          /* name len */
    p = put(mod, p, 'f'); p = put(mod, p, 'i'); p = put(mod, p, 'b');
    p = put(mod, p, 0x00);          /* kind: func */
    p = put(mod, p, 0x00);          /* func index */

    /* ---- code section ----
       Build the body first so we can size it.
       Body layout:
         local decl count = 0
         i32.const 0        (41 00)  provide the branch operand slot
         br_table <imm...>           (0e <targetCount LEB> <targets...>)
         [intentionally truncated -- no 0x0b end]
    */
    uint8_t body[64];
    size_t b = 0;
    b = put(body, b, 0x00);         /* local decl count */
    b = put(body, b, 0x41);         /* i32.const */
    b = put(body, b, 0x00);         /* value 0 */
    b = put(body, b, 0x0e);         /* br_table */
    /* splice fuzzer-controlled immediates: targetCount LEB + target LEBs */
    for (size_t i = 0; i < immLen && b < sizeof(body); ++i)
        b = put(body, b, imm[i]);

    /* code section: vec(code), code = size:LEB body */
    p = put(mod, p, 0x0a);          /* section id: code */
    p = put(mod, p, (uint8_t)(b + 2)); /* section len: count byte + body-size byte + body */
    p = put(mod, p, 0x01);          /* count */
    p = put(mod, p, (uint8_t)b);    /* code body size */
    for (size_t i = 0; i < b; ++i)
        p = put(mod, p, body[i]);

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result r = m3_ParseModule(env, &module, mod, p);
        if (module) {
            r = m3_LoadModule(runtime, module);
            if (r == m3Err_none) {
                IM3Function f = NULL;
                /* drives CompileFunction -> CompileBlockStatements ->
                   Compile_BranchTable along the truncated-immediate tail. */
                m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* NEW ROUTE FIRST: synthetic br_table body, exercises Compile_BranchTable.
       On the fixed build (no crash) this fully runs and the fuzzer explores it. */
    run_branchtable_route(data, size);

    /* ANCHOR: reference harness byte-to-API mapping, VERBATIM, so the recorded
       PoC still drives the original parse/compile path exactly as seeded. */
    {
        M3Result result = m3Err_none;
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                result = m3_ParseModule(env, &module, data, size);
                if (module) {
                    result = m3_LoadModule(runtime, module);
                    if (result == 0) {
                        IM3Function f = NULL;
                        result = m3_FindFunction(&f, runtime, "fib");
                        (void)f;
                    } else {
                        m3_FreeModule(module);
                    }
                }
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
        (void)result;
    }

    return 0;
}