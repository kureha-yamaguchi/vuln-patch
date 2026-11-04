#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* Public extension entry point (source/extensions/m3_extensions.c). */
M3Result m3_InjectFunction (IM3Module i_module, int32_t * io_functionIndex,
                            const char * const i_signature,
                            const uint8_t * const i_wasmBytes,
                            bool i_doCompilation);

/* Build a function body (size-LEB prefixed, as m3_InjectFunction expects)
 * that ends in a memory load/store opcode with truncated / fuzz-owned
 * immediates, so Compile_Load_Store's two ReadLEB_u32 calls run at the
 * tail of the code window. Parameters are derived from the tail of the
 * input without altering the bytes handed to m3_ParseModule. */
static size_t BuildLoadStoreBody (uint8_t *out, size_t cap,
                                  const uint8_t *data, size_t size)
{
    uint8_t body[64];
    size_t n = 0;

    uint8_t sel   = data[size - 1];
    uint8_t ctl   = data[size - 2];
    uint8_t opcode = (uint8_t)(0x28 + (sel % 23));   /* 0x28 .. 0x3e */

    body[n++] = 0x00;                 /* local decl count */
    body[n++] = 0x41; body[n++] = 0x00; /* i32.const 0 : address */

    if (opcode >= 0x36) {             /* store: needs a value operand */
        switch (opcode) {
        case 0x37: case 0x3c: case 0x3d: case 0x3e:
            body[n++] = 0x42; body[n++] = 0x00; break;          /* i64.const */
        case 0x38:
            body[n++] = 0x43; memset (body + n, 0, 4); n += 4; break; /* f32.const */
        case 0x39:
            body[n++] = 0x44; memset (body + n, 0, 8); n += 8; break; /* f64.const */
        default:
            body[n++] = 0x41; body[n++] = 0x00; break;          /* i32.const */
        }
    }

    body[n++] = opcode;

    /* fuzz-owned immediates: 0..7 raw bytes (may be unterminated LEBs) */
    size_t nimm = ctl & 7;
    for (size_t i = 0; i < nimm; ++i) {
        size_t idx = (size >= 3 + i) ? size - 3 - i : 0;
        body[n++] = data[idx];
    }

    /* optionally drop nothing / an end / a drop+end after the op */
    if (ctl & 0x10) {
        if (opcode < 0x36) body[n++] = 0x1a; /* drop */
        body[n++] = 0x0b;                    /* end */
    }

    if (n + 1 > cap) return 0;
    out[0] = (uint8_t) n;  /* n < 128: single-byte LEB */
    memcpy (out + 1, body, n);
    return n + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        /* larger stack than the reference so constant-expression
         * evaluation during load does not overflow the runtime stack */
        IM3Runtime runtime = m3_NewRuntime (env, 64*1024, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    /* New route: inject a function whose code ends in a
                     * load/store opcode and compile it immediately
                     * (m3_InjectFunction -> CompileFunction ->
                     *  CompileBlockStatements -> Compile_Load_Store ->
                     *  ReadLEB_u32 -> ReadLebUnsigned). */
                    uint8_t buf[96];
                    memset (buf, 0, sizeof (buf));
                    size_t blen = BuildLoadStoreBody (buf, sizeof (buf) - 8, data, size);
                    if (blen) {
                        int32_t funcIndex = -1;
                        (void) m3_InjectFunction (module, &funcIndex, "v()", buf, true);
                    }

                    /* Anchor: same call as the reference harness. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                    (void) f;
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    return 0;
}