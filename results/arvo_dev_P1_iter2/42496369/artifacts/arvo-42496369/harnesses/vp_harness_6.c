//
//  Wasm3 fuzz harness — root-cause probe for ReadLebUnsigned over-read
//  via InitElements / CompileFunction reached through m3_FindFunction.
//
//  Keep the reference harness byte-to-API mapping EXACTLY: pass (data, size)
//  straight to m3_ParseModule, then LoadModule, then FindFunction("fib").
//  Exploration is added only AFTER the anchor path, so the PoC still crashes.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            /* ANCHOR: identical byte-to-API mapping as the reference harness. */
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    /* Primary anchor route: FindFunction("fib") compiles the
                     * function body, driving CompileFunction ->
                     * CompileBlockStatements -> Compile_ExtendedOpcode ->
                     * InitElements -> ReadLEB_u32 -> ReadLebUnsigned. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* EXPLORATION 1: try additional function names so that
                     * other functions in the module get compiled through the
                     * same CompileFunction / ReadLEB region, exercising
                     * different wasm bodies the compiler walks. */
                    static const char * const names[] = {
                        "main", "start", "_start", "run", "f", "func",
                        "test", "a", "0", "memory"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* EXPLORATION 2: run start function path (m3_RunStart is
                     * called inside m3_FindFunction, but also exercise it
                     * directly via the module if a start section exists —
                     * reached here only through re-entrant FindFunction). */
                    {
                        IM3Function h = NULL;
                        /* Re-lookup to drive CompileFunction again for any
                         * already-found-but-recompilable function. */
                        m3_FindFunction (&h, runtime, "fib");
                        if (h) {
                            /* Attempt a call to drive CallIndirect / Compile
                             * exec paths that also reach ReadLEB-based code. */
                            m3_CallV (h);
                        }
                    }
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    (void)result;
    return 0;
}