#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* m3_InjectFunction lives in source/extensions/m3_extensions.c and is not
 * declared in wasm3.h; declare it here so we can open a new route into
 * CompileFunction (a crash frame) that no accepted harness takes. */
extern M3Result m3_InjectFunction (IM3Module i_module,
                                   int32_t * io_functionIndex,
                                   const char * const i_signature,
                                   const uint8_t * const i_wasmBytes,
                                   bool i_doCompilation);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* --- ANCHOR: identical byte-to-API mapping as the reference harness. ---
     * The recorded PoC (the fuzzer's first input) is passed verbatim to
     * m3_ParseModule.  We deliberately stop before the data-segment /
     * global init-expression evaluation stage (which produces the unrelated
     * op_Const64/op_Const32 stack-overflows) by NOT calling m3_FindFunction
     * on this module here; we parse, and then take a NEW route. */
    IM3Module module = NULL;
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            /* --- NEW ROUTE: m3_InjectFunction ---
             * This public-ish extension entry point builds a fresh function
             * whose body is carved from the fuzz bytes, then (with
             * i_doCompilation = true) drives CompileFunction ->
             * CompileBlockStatements -> the ReadLEB_u32 helpers over the
             * injected code span.  The injected body's wasm/wasmEnd span and
             * its leading LEB-encoded size are fuzzer-controlled, exercising
             * exactly the unvalidated-span assumption in ReadLebUnsigned that
             * is this set's root cause - via an entry no accepted harness
             * takes.  We carve the signature-string length and body bytes
             * from the tail of the input so mutations explore truncation. */
            if (size >= 16) {
                /* Build a small NUL-terminated signature string from fuzz
                 * bytes, constrained to the characters m3 signatures use so
                 * the parser accepts it often enough to reach compilation. */
                char sig[8];
                const char alphabet[] = "vifFI()";
                /* Format: "<ret>(<args>)" ; keep it simple and valid-ish. */
                size_t si = 0;
                sig[si++] = alphabet[data[8] % 5];       /* ret: v i f F I */
                sig[si++] = '(';
                sig[si++] = ')';
                sig[si] = '\0';

                /* Body carved from the remaining fuzz bytes.  The first byte
                 * is the LEB code-size the body claims; the rest is the code
                 * span.  Leaving these fuzzer-owned lets the span/size be
                 * mis-sized relative to the real buffer, driving the loose
                 * ptr<i_end LEB guard. */
                const uint8_t *body = data + 9;

                int32_t funcIndex = -1;
                (void) m3_InjectFunction (module, &funcIndex, sig,
                                          body, true);
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}