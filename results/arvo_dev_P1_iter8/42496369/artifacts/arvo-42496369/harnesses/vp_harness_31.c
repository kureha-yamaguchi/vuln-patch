#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/* m3_InjectFunction is a public extension entry point declared in wasm3.h
 * builds that enable extensions. Forward-declare defensively in case the
 * prototype is behind a macro; the real symbol is provided by the project. */
#ifndef d_m3HasExtensions
M3Result m3_InjectFunction (IM3Module i_module,
                            int32_t * io_functionIndex,
                            const char * const i_signature,
                            const uint8_t * const i_wasmBytes,
                            bool i_doCompilation);
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* ANCHOR: same byte-to-API mapping as the reference harness.
     * Feed the whole (data, size) to m3_ParseModule unchanged so the
     * recorded PoC remains a valid seed and drives the type-section /
     * parse path (ParseSection_Type -> ReadLEB_u32 -> ReadLebUnsigned). */
    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        /* NEW ROUTE: instead of m3_LoadModule (which reaches the
         * already-found op_Const64 data-segment path) we drive the parsed
         * module through m3_InjectFunction. That public entry point hands a
         * fuzzer-controlled wasm code span to CompileFunction, which calls
         * ReadLEB_u32(&size, &o->wasm, o->wasmEnd) as the very first read.
         * A mis-sized / truncated body makes that LEB read walk the span
         * with only the ptr<i_end guard -- exactly the root-cause
         * assumption, reached via a route no accepted harness takes. */

        /* Carve the injected body from the tail of the fuzz input so the
         * fuzzer owns the code-span bytes CompileFunction/ReadLEB_u32 read.
         * We build a minimal, library-owned body buffer here. */
        uint8_t body[64];
        size_t blen = 0;

        /* Use fuzz bytes to form a LEB "size" prefix and a few opcode bytes.
         * CompileFunction reads this as the body-size LEB then compiles. */
        if (size >= 12) {
            /* pull a couple of control bytes from the input */
            uint8_t ctl0 = data[8];
            uint8_t ctl1 = data[9];
            uint8_t ctl2 = data[10];
            uint8_t ctl3 = data[11];

            /* LEB-encoded size byte (fuzzer-controlled, may be bogus/large) */
            body[blen++] = ctl0;           /* numLocals LEB / size-ish */
            body[blen++] = ctl1;
            body[blen++] = ctl2;
            body[blen++] = ctl3;

            /* splice remaining fuzz bytes into the body opcode stream */
            size_t off = 12;
            while (off < size && blen < sizeof(body) - 1) {
                body[blen++] = data[off++];
            }
            body[blen] = 0x0b; /* end opcode so a well-formed body can finish */
            if (blen < sizeof(body)) blen++;

            int32_t funcIndex = -1;
            /* "v_v" style trivial signature; i_doCompilation=true forces the
             * CompileFunction -> ReadLEB_u32 code path immediately. */
            (void) m3_InjectFunction (module, &funcIndex, "v()",
                                      body, true);
        }

        /* Also re-anchor the original lookup route after the new route, so
         * mutations that reshape the module into the element/compile path
         * still get a chance to reach the crash neighbourhood. We free the
         * module ourselves since we never handed it to m3_LoadModule. */
        m3_FreeModule (module);
    }

    (void) result;
    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}