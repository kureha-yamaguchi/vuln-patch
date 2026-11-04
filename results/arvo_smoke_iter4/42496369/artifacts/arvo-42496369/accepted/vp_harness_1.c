#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H2: ReadLEB_u32 via the function-body compile path (NOT the 0xfc route).
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> m3_ParseModule / m3_LoadModule
 *          -> m3_FindFunction
 *          -> CompileFunction
 *          -> CompileBlockStatements
 *          -> Compile_GetLocal / Compile_SetLocal / Compile_Branch -> ReadLEB_u32
 *          -> ReadLebUnsigned
 *
 * Root cause under test: ReadLebUnsigned advances a (bytes,end) pointer under a
 * lone `ptr < i_end` test. Many compile-opcode callers (local.get/local.set/br)
 * forward o->wasm / o->wasmEnd and trust that enough bytes remain for the LEB
 * immediate. If a function body ends right after such an opcode (the immediate
 * byte is missing, or wasmEnd was set inconsistently during parse), the LEB read
 * starts at/near end and relies solely on that guard.
 *
 * Strategy:
 *   - Build a valid WASM container in the harness: magic/version, a type section
 *     with one (func () -> ()) type, a function section, an export section naming
 *     the function so m3_FindFunction locates & compiles it, and a code section.
 *   - The code section's single function body is carved from the fuzz bytes, so
 *     the fuzzer owns the trailing opcode byte(s) and the body length. local.get
 *     / local.set / br and friends all take a LEB immediate; a body ending on one
 *     of those opcodes drives ReadLEB_u32 right up against wasmEnd.
 *   - We export the function under the name the reference harness looks up ("fib")
 *     so the PoC seed and this container share the same lookup entry point.
 *
 * We do NOT re-encode or translate the fuzz bytes: the body payload is spliced in
 * verbatim, so a mutated PoC body still reaches the compile path. We never clamp
 * the controlling fields (body length / opcode bytes).
 */

/* Fixed module prefix: everything up to and including the code section header,
 * with the function-body length and body supplied from the fuzz input.
 *
 * Section layout we emit:
 *   magic + version
 *   type section (id 1): 1 type: func () -> ()
 *   function section (id 3): 1 func, type 0
 *   export section (id 7): export "fib" -> func 0
 *   code section (id 10): 1 body, <len> <body bytes...>
 */

static const uint8_t kPrefix[] = {
    /* magic */        0x00, 0x61, 0x73, 0x6d,
    /* version */      0x01, 0x00, 0x00, 0x00,

    /* type section */ 0x01, 0x04,       /* id=1, size=4 */
                       0x01,             /* count=1 */
                       0x60, 0x00, 0x00, /* func, 0 params, 0 results */

    /* func section */ 0x03, 0x02,       /* id=3, size=2 */
                       0x01,             /* count=1 */
                       0x00,             /* func0 -> type0 */

    /* export section */
                       0x07, 0x07,       /* id=7, size=7 */
                       0x01,             /* count=1 */
                       0x03, 'f','i','b',/* name len=3, "fib" */
                       0x00,             /* kind=func */
                       0x00,             /* func index 0 */
};

/* We must assemble the code section with a size that matches the body we splice.
 * Keep bodies small (<=127) so section/body size are single-byte LEBs; the
 * fuzzer still controls the trailing bytes, which is what matters for the LEB
 * reads at end-of-body. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve: first byte selects how many fuzz bytes form the function body.
     * The rest is the body payload (local-count prologue + opcodes). */
    if (size < 2)
        return 0;

    size_t bodyAvail = size - 1;
    size_t bodyLen = data[0];                 /* fuzzer owns the body length */
    if (bodyLen > bodyAvail)
        bodyLen = bodyAvail;
    if (bodyLen > 120)
        bodyLen = 120;                        /* keep single-byte LEBs for size */
    if (bodyLen == 0)
        return 0;

    const uint8_t *bodyBytes = data + 1;

    /* Assemble the full module. Max module size is bounded (<= ~256 bytes). */
    uint8_t mod[sizeof(kPrefix) + 8 + 128];
    size_t n = 0;

    memcpy(mod, kPrefix, sizeof(kPrefix));
    n = sizeof(kPrefix);

    /* code section: id=10, size = 1 (count) + 1 (bodyLen LEB) + bodyLen */
    uint8_t codeContentLen = (uint8_t)(1 /*count*/ + 1 /*bodySizeLEB*/ + bodyLen);
    mod[n++] = 0x0a;                 /* code section id */
    mod[n++] = codeContentLen;       /* code section payload size */
    mod[n++] = 0x01;                 /* 1 function body */
    mod[n++] = (uint8_t)bodyLen;     /* body size (single-byte LEB) */
    memcpy(mod + n, bodyBytes, bodyLen);
    n += bodyLen;

    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        result = m3_ParseModule(env, &module, mod, (uint32_t)n);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* This is the divergence from the reference harness: we drive the
                 * same parsed module straight into the compile path for the named
                 * function, which runs CompileFunction -> CompileBlockStatements
                 * -> Compile_GetLocal/SetLocal/Branch -> ReadLEB_u32 over the
                 * fuzzer-controlled body that may end right on a LEB-immediate
                 * opcode. */
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}