#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H2: Compile_Load_Store sibling route.
 *
 * Root cause: ReadLebUnsigned advances *io_bytes through [*io_bytes, i_end)
 * trusting that the window was validated; a load/store opcode at the tail of a
 * truncated code body reaches ReadLEB_u32 (alignHint, memoryOffset) with
 * o->wasm at/near o->wasmEnd and no further guard.
 *
 * Strategy: build a minimal-but-valid wasm module container in the harness
 * (magic/version, type section, function section, code section) and splice the
 * fuzz bytes into the *code body* of function "fib". That way m3_ParseModule
 * accepts the module, m3_LoadModule succeeds, and m3_FindFunction triggers
 * CompileFunction -> CompileBlockStatements -> (* opinfo->compiler) with
 * fuzzer-controlled opcodes/immediates driving the load/store branch.
 *
 * The fuzzer owns the code-body bytes entirely (opcodes, LEB immediates,
 * truncation), so it can place e.g. 0x28 (i32.load) with no following
 * immediates at the very end of the body.
 */

/* append a byte */
static size_t put8(uint8_t *buf, size_t pos, uint8_t v) {
    buf[pos] = v;
    return pos + 1;
}

/* append an unsigned LEB128 value */
static size_t putleb(uint8_t *buf, size_t pos, uint32_t v) {
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[pos++] = b;
    } while (v);
    return pos;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > 128 * 1024)
        return 0;

    /* The fuzzed bytes become the inner code body expression of the function.
     * We cap to keep per-exec work bounded. */
    size_t bodyExprLen = size;

    /* Build module into a heap buffer sized generously. */
    size_t cap = bodyExprLen + 256;
    uint8_t *mod = (uint8_t *) malloc(cap);
    if (!mod)
        return 0;

    size_t p = 0;

    /* ---- wasm header: magic + version ---- */
    p = put8(mod, p, 0x00); p = put8(mod, p, 0x61);
    p = put8(mod, p, 0x73); p = put8(mod, p, 0x6d);
    p = put8(mod, p, 0x01); p = put8(mod, p, 0x00);
    p = put8(mod, p, 0x00); p = put8(mod, p, 0x00);

    /* ---- Type section (id 1) ----
     * one type: () -> () : 0x60 0x00 0x00
     */
    p = put8(mod, p, 0x01);          /* section id */
    p = put8(mod, p, 0x04);          /* section size */
    p = put8(mod, p, 0x01);          /* count = 1 */
    p = put8(mod, p, 0x60);          /* func form */
    p = put8(mod, p, 0x00);          /* num params */
    p = put8(mod, p, 0x00);          /* num results */

    /* ---- Function section (id 3) ----
     * one function, type index 0
     */
    p = put8(mod, p, 0x03);          /* section id */
    p = put8(mod, p, 0x02);          /* section size */
    p = put8(mod, p, 0x01);          /* count = 1 */
    p = put8(mod, p, 0x00);          /* type index 0 */

    /* ---- Export section (id 7) ----
     * export function 0 as "fib" so m3_FindFunction locates it.
     */
    {
        /* body: count(1) | name_len(3) "fib" | kind(0=func) | index(0) */
        p = put8(mod, p, 0x07);      /* section id */
        p = put8(mod, p, 0x07);      /* section size = 1+1+3+1+1 */
        p = put8(mod, p, 0x01);      /* export count = 1 */
        p = put8(mod, p, 0x03);      /* name length */
        p = put8(mod, p, 'f');
        p = put8(mod, p, 'i');
        p = put8(mod, p, 'b');
        p = put8(mod, p, 0x00);      /* export kind: func */
        p = put8(mod, p, 0x00);      /* func index 0 */
    }

    /* ---- Code section (id 10) ----
     * one code entry. The entry = body_size LEB + body.
     * The body = locals_count LEB (0) + <fuzzed expression bytes>.
     *
     * We hand the fuzzer the expression bytes directly, so it can end the
     * function body with a load/store opcode (e.g. 0x28 i32.load) followed by
     * truncated / absent LEB immediates, exercising Compile_Load_Store's
     * unguarded ReadLEB_u32 reads against o->wasm/o->wasmEnd.
     */
    {
        /* Inner body: locals_count (1 byte, value 0) + expression */
        size_t innerLen = 1 + bodyExprLen;

        /* We need the code section size = size(body_size LEB) + innerLen,
         * and the code section itself is preceded by count(1). Compute via a
         * temp so the LEB widths are correct. */

        /* First, lay down code section header with a placeholder we fix up. */
        p = put8(mod, p, 0x0a);      /* section id = 10 */

        /* Compute code section content length:
         *   count(1 byte) + bodySizeLEB + innerLen
         * bodySize = innerLen
         */
        uint8_t bodySizeLeb[5];
        size_t bsl = 0;
        {
            uint32_t v = (uint32_t) innerLen;
            do {
                uint8_t b = v & 0x7f;
                v >>= 7;
                if (v) b |= 0x80;
                bodySizeLeb[bsl++] = b;
            } while (v);
        }

        size_t codeContentLen = 1 /*count*/ + bsl + innerLen;

        p = putleb(mod, p, (uint32_t) codeContentLen);  /* section size */
        p = put8(mod, p, 0x01);      /* code count = 1 */

        /* body size LEB */
        for (size_t i = 0; i < bsl; ++i)
            p = put8(mod, p, bodySizeLeb[i]);

        /* locals vector count = 0 */
        p = put8(mod, p, 0x00);

        /* fuzzed expression bytes (owned entirely by the fuzzer) */
        memcpy(mod + p, data, bodyExprLen);
        p += bodyExprLen;
    }

    /* ---- run through the real API ---- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t) p);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* Drive CompileFunction -> CompileBlockStatements ->
                     * Compile_Load_Store via the fuzzed code body. */
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "fib");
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