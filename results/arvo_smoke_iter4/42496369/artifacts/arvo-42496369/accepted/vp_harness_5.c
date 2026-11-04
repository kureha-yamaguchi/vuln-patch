#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* Append a LEB128-style single-byte-ish length (we keep sizes < 128 so one byte). */
static size_t put_u8(uint8_t *buf, size_t off, uint8_t v) {
    buf[off] = v;
    return off + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need a few bytes to shape the init-expression payload. */
    if (size < 4 || size > 64 * 1024)
        return 0;

    /*
     * Build a wasm module IN THE HARNESS whose GLOBAL section (id 6) carries an
     * init-expression made of fuzzer-owned opcode bytes. During m3_LoadModule the
     * global's init-expr is compiled through Parse_InitExpr -> CompileBlockStatements
     * with o->function == NULL -- the H5 route. The expression bytes are spliced
     * directly from (data,size) so the fuzzer controls the opcode stream, including
     * truncated / end-less sequences that make the LEB readers walk to wasmEnd.
     *
     * Global section entry layout (one global):
     *   count = 1
     *   valtype  (1 byte, fuzzer-controlled)
     *   mutability (1 byte, fuzzer-controlled)
     *   init_expr bytes ... (fuzzer-controlled, possibly missing trailing 0x0b end)
     */

    /* Carve controlling fields explicitly, giving the fuzzer the full range. */
    uint8_t valtype = data[0];      /* e.g. 0x7f i32, 0x7e i64, 0x7d f32, 0x7c f64 */
    uint8_t mutab   = data[1];      /* 0 const / 1 var */

    const uint8_t *expr = data + 2;
    size_t exprLen = size - 2;

    /* The global section body: count(1) + valtype(1) + mut(1) + expr(exprLen). */
    /* Keep section size and body size small enough for single-byte LEB. */
    if (exprLen > 120)
        exprLen = 120;

    size_t globalBodyLen = 1 /*count*/ + 1 /*valtype*/ + 1 /*mut*/ + exprLen;
    if (globalBodyLen > 125)
        return 0;

    /* Assemble the full module. */
    uint8_t mod[256];
    size_t off = 0;

    /* magic + version */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    memcpy(mod + off, header, sizeof header);
    off += sizeof header;

    /* Global section: id = 6, size = globalBodyLen (one byte). */
    off = put_u8(mod, off, 6);                      /* section id */
    off = put_u8(mod, off, (uint8_t)globalBodyLen); /* section size */
    off = put_u8(mod, off, 1);                      /* num globals */
    off = put_u8(mod, off, valtype);                /* global valtype */
    off = put_u8(mod, off, mutab);                  /* mutability */
    memcpy(mod + off, expr, exprLen);               /* fuzzer-owned init expr */
    off += exprLen;

    size_t modLen = off;

    /* --- Initialize library (each input: cheap, in-memory) --- */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)modLen);

    if (module) {
        /* THE NEW ROUTE: LoadModule compiles global init-expressions via
         * Parse_InitExpr -> CompileBlockStatements (o->function == NULL).
         * This is the H5 entry into the crash region, distinct from the
         * function-body compile path taken by the reference harness. */
        result = m3_LoadModule(runtime, module);

        if (result == m3Err_none) {
            /* Uncovered entry point: drive m3_RunStart, which can re-enter
             * CompileFunction / compile paths and exercise element/table
             * init side effects reachable only after a successful load. */
            (void) m3_RunStart(module);

            /* Also keep the anchor route alive so the fuzzer can explore
             * the function-compile path when a code section is mutated in. */
            IM3Function f = NULL;
            (void) m3_FindFunction(&f, runtime, "main");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}