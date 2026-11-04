#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H4: CompileFunction's own ReadLEB_u32(&size,&o->wasm,o->wasmEnd) on a
 * per-function code-body span.  The reference harness reaches CompileFunction
 * through m3_FindFunction("fib"); we instead force compilation through a
 * declared *start function* (section id 8), so compilation happens inside
 * m3_LoadModule -> m3_RunStart -> CompileFunction without any name lookup.
 *
 * We build a Type/Function/Code module and designate function 0 as the start
 * function.  The Code section's per-body size LEB and the body bytes come
 * straight from the fuzz input, so the fuzzer owns the exact field whose
 * mis-sizing makes CompileFunction's first ReadLEB_u32 (and the subsequent
 * CompileBlockStatements loop) read off a mis-computed o->wasm/o->wasmEnd span.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a couple of bytes to carve a body from. */
    if (size < 4 || size > 128 * 1024) {
        return 0;
    }

    /*
     * Carve: use the first byte to pick the declared code-section body size
     * LEB (single-byte LEB, 0..0x7f), and let the remaining fuzz bytes be the
     * raw function body.  Deliberately do NOT make the declared size agree
     * with the real body length: that inconsistency is exactly the span
     * mis-sizing the root cause is about, so we hand the whole range to the
     * fuzzer unclamped.
     */
    uint8_t declaredBodySize = data[0] & 0x7f;

    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    /* Keep the container bounded so emission stays fast and in-bounds. */
    if (bodyLen > 4096) {
        bodyLen = 4096;
    }

    /* Assemble the wasm module in a stack buffer. */
    static uint8_t mod[8192];
    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    for (size_t i = 0; i < 8; ++i) mod[p++] = header[i];

    /* Type section (id 1): one type () -> () */
    mod[p++] = 0x01;        /* section id */
    mod[p++] = 0x04;        /* section size */
    mod[p++] = 0x01;        /* num types */
    mod[p++] = 0x60;        /* func */
    mod[p++] = 0x00;        /* num params */
    mod[p++] = 0x00;        /* num results */

    /* Function section (id 3): one function, type index 0 */
    mod[p++] = 0x03;        /* section id */
    mod[p++] = 0x02;        /* section size */
    mod[p++] = 0x01;        /* num functions */
    mod[p++] = 0x00;        /* type index 0 */

    /* Start section (id 8): start function index 0.
     * This makes m3_LoadModule call m3_RunStart, which compiles function 0. */
    mod[p++] = 0x08;        /* section id */
    mod[p++] = 0x01;        /* section size */
    mod[p++] = 0x00;        /* start func index 0 */

    /*
     * Code section (id 10): one body.  We write:
     *   - num bodies = 1
     *   - per-body size = declaredBodySize (fuzzer-controlled, may lie)
     *   - the fuzz bytes as the body payload
     * The outer section size is computed from the actual bytes we emit, but
     * the per-body size LEB (declaredBodySize) is left inconsistent with the
     * payload length so CompileFunction's ReadLEB_u32(&size,...) and the parse
     * phase's wasmEnd computation disagree -> the sibling span condition.
     */
    {
        /* content of the code section (after its own size LEB): */
        /* [num bodies=1][bodySizeLEB][body...] */
        size_t codeContentLen = 1 /*num bodies*/ + 1 /*body size LEB*/ + bodyLen;

        if (p + 2 + codeContentLen >= sizeof(mod)) {
            /* keep in-bounds; trim body */
            size_t avail = sizeof(mod) - (p + 2 + 2);
            if (bodyLen > avail) bodyLen = avail;
            codeContentLen = 1 + 1 + bodyLen;
        }

        mod[p++] = 0x0a;                      /* section id = 10 */
        /* code section size as single-byte LEB if it fits */
        if (codeContentLen < 0x80) {
            mod[p++] = (uint8_t)codeContentLen;
        } else {
            /* two-byte LEB */
            mod[p++] = (uint8_t)((codeContentLen & 0x7f) | 0x80);
            mod[p++] = (uint8_t)((codeContentLen >> 7) & 0x7f);
        }

        mod[p++] = 0x01;                      /* num function bodies */
        mod[p++] = declaredBodySize;          /* per-body size (fuzzed, may lie) */
        for (size_t i = 0; i < bodyLen; ++i) {
            mod[p++] = body[i];
        }
    }

    /* Drive the real API: parse, then load (which triggers start -> compile). */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, p);
        if (module) {
            /*
             * NEW ROUTE: m3_LoadModule here reaches CompileFunction via the
             * start-section path (m3_RunStart), not via m3_FindFunction.
             * This exercises the same per-function code-span ReadLEB_u32 under
             * a different public entry order than every accepted harness.
             */
            result = m3_LoadModule(runtime, module);

            if (result == 0) {
                /*
                 * If the start path did not already compile (no start section
                 * honoured / start deferred), also try a name-based lookup so
                 * the body still reaches CompileFunction.  Harmless if it
                 * fails; keeps the path alive on the fixed build.
                 */
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "start");
                (void) m3_FindFunction(&f, runtime, "main");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}