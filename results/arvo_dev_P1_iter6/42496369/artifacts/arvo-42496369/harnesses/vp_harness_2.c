#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H3: Compile_CallIndirect sibling.
 *
 * Route: m3_CompileModule -> CompileFunction -> CompileBlockStatements ->
 *        call_indirect (0x11) -> Compile_CallIndirect ->
 *        ReadLEB_u32 / ReadLEB_i7 on o->wasm / o->wasmEnd -> ReadLebUnsigned.
 *
 * We build a minimal, valid-enough WASM container in the harness:
 *   - magic + version
 *   - Type section:     one type () -> ()
 *   - Function section: one function of type 0
 *   - Code section:     one body that executes 0x11 (call_indirect) followed
 *                       by fuzzer-controlled LEB bytes (typeIndex / reserved).
 *
 * The fuzzer owns:
 *   - the declared code-body size LEB (carved from input) which may disagree
 *     with the real remaining bytes, leaving o->wasm/o->wasmEnd inconsistent,
 *   - the bytes following the call_indirect opcode (the LEBs that
 *     Compile_CallIndirect decodes with no re-check against o->wasmEnd).
 *
 * We call the public m3_CompileModule (not used by the accepted harnesses)
 * so every function body is compiled without depending on an exported name.
 */

static void append(uint8_t *buf, size_t *len, size_t cap, uint8_t b) {
    if (*len < cap) buf[(*len)++] = b;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 256 * 1024)
        return 0;

    /* Carve a controlling byte: the declared code-body size LEB value.
     * We let the fuzzer drive it fully (not clamped to the real length). */
    uint8_t declaredBodySize = data[0];

    /* The remaining bytes become the raw tail of the function body, spliced
     * right after the call_indirect opcode. The fuzzer owns these LEBs. */
    const uint8_t *tail = data + 1;
    size_t tailLen = size - 1;

    /* Build the module. */
    static const uint8_t header[] = {
        0x00, 0x61, 0x73, 0x6d,  /* \0asm */
        0x01, 0x00, 0x00, 0x00,  /* version 1 */
    };

    size_t cap = size + 64;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) return 0;

    size_t n = 0;
    for (size_t i = 0; i < sizeof(header); ++i)
        append(mod, &n, cap, header[i]);

    /* Type section (id 1): 1 type, () -> () */
    append(mod, &n, cap, 0x01);  /* section id */
    append(mod, &n, cap, 0x04);  /* section size */
    append(mod, &n, cap, 0x01);  /* num types */
    append(mod, &n, cap, 0x60);  /* func */
    append(mod, &n, cap, 0x00);  /* num params */
    append(mod, &n, cap, 0x00);  /* num results */

    /* Function section (id 3): 1 function of type 0 */
    append(mod, &n, cap, 0x03);  /* section id */
    append(mod, &n, cap, 0x02);  /* section size */
    append(mod, &n, cap, 0x01);  /* num functions */
    append(mod, &n, cap, 0x00);  /* type index 0 */

    /*
     * Code section (id 10):
     *   num bodies = 1
     *   body:
     *     bodySize  = <fuzzer-controlled declaredBodySize>
     *     localDecl = 0 (no locals)
     *     0x11      = call_indirect
     *     <tail>    = fuzzer bytes (typeIndex / reserved LEBs, possibly truncated)
     *
     * The declared bodySize is intentionally fuzzer-driven: ParseSection_Code
     * uses it to compute io_function->wasmEnd, so a value inconsistent with the
     * real remaining bytes leaves the compiler's o->wasm/o->wasmEnd bracketing
     * an out-of-bounds range — the exact assumption ReadLebUnsigned makes.
     */
    append(mod, &n, cap, 0x0a);  /* section id = 10 (code) */

    /* Compute the real code-section content now so we can emit its size. */
    /* content = numBodies(1) + bodySizeLEB(1) + body(localDecl + opcode + tail) */
    /* We keep bodySize as a single byte LEB (fuzzer value, low 7 bits used
     * by the reader regardless; high bit may extend but that's fine/intended). */

    /* localDecl(1) + call_indirect(1) + tail */
    size_t realBody = 1 /*localDecl*/ + 1 /*0x11*/ + tailLen;
    size_t codeContent = 1 /*numBodies*/ + 1 /*bodySizeLEB*/ + realBody;

    /* Section size as single-byte LEB if it fits, else two bytes. */
    if (codeContent < 0x80) {
        append(mod, &n, cap, (uint8_t)codeContent);
    } else {
        append(mod, &n, cap, (uint8_t)((codeContent & 0x7f) | 0x80));
        append(mod, &n, cap, (uint8_t)((codeContent >> 7) & 0x7f));
        /* adjust: with 2-byte size LEB the content count is unchanged */
    }

    append(mod, &n, cap, 0x01);               /* num bodies */
    append(mod, &n, cap, declaredBodySize);   /* fuzzer-controlled body size LEB */
    append(mod, &n, cap, 0x00);               /* local decl count = 0 */
    append(mod, &n, cap, 0x11);               /* call_indirect opcode */

    for (size_t i = 0; i < tailLen; ++i)
        append(mod, &n, cap, tail[i]);

    /* Now drive the real library. */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, n);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* NEW ROUTE: compile every function body up-front via the
                     * public m3_CompileModule entry point. This exercises
                     * Compile_CallIndirect (and ReadLEB_u32/ReadLEB_i7 on the
                     * function-body cursor) without needing a named export. */
                    (void)m3_CompileModule(runtime);

                    /* Also try the FindFunction path for coverage overlap/anchor. */
                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "fib");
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