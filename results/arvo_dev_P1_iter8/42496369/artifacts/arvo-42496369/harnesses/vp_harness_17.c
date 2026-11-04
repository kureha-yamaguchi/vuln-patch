#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAX_WASM (256*1024)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > MAX_WASM) {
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

    IM3Module module = NULL;

    /* ANCHOR: identical byte-to-API mapping as the reference harness.
     * Pass the whole (data, size) buffer unchanged to m3_ParseModule so
     * the recorded PoC remains a valid seed and reaches its crash site. */
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {

            /* Reference path first: forces compilation of "fib" which, for
             * the PoC, runs CompileFunction -> CompileBlockStatements and
             * dispatches the function body opcodes (including br_table 0x0E
             * -> Compile_BranchTable -> ReadLEB_u32 -> ReadLebUnsigned). */
            IM3Function f = NULL;
            result = m3_FindFunction (&f, runtime, "fib");

            /* EXPLORE around the anchor: drive the same parsed/loaded module
             * through additional compile entry points the accepted set does
             * not take. These names let the fuzzer's mutated modules compile
             * OTHER function bodies (whichever contain a br_table), exercising
             * Compile_BranchTable on differently-shaped / truncated code spans
             * where the trusted o->wasm/o->wasmEnd range may be bogus. */
            static const char * const names[] = {
                "main", "_start", "start", "test", "f", "func",
                "run", "call", "export", "a", "b", "0"
            };
            for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                IM3Function g = NULL;
                /* Each lookup that hits an uncompiled function triggers
                 * CompileFunction over that function's own code span. */
                (void) m3_FindFunction (&g, runtime, names[i]);
            }

            /* NEW ROUTE: m3_RunStart is not called directly by any accepted
             * harness as its own entry. If the loaded module declares a start
             * function, this compiles and runs it over its code span — another
             * path into CompileFunction / CompileBlockStatements that may carry
             * a br_table opcode and reach the same ReadLEB_u32 helper on an
             * unvalidated o->wasm/o->wasmEnd range. */
            (void) m3_RunStart (module);

        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}