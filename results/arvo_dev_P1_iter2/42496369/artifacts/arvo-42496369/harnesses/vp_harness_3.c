//
// Variant-analysis harness for wasm3 ReadLebUnsigned root cause.
// Mirrors the reference fuzzer's byte-to-API mapping exactly so the
// recorded PoC remains valid, then explores additional call paths.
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
            // Same mapping as the reference harness: raw (data,size) -> parse.
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    // Primary anchor: drive compilation through m3_FindFunction,
                    // which reaches CompileFunction -> CompileBlockStatements ->
                    // Compile_ExtendedOpcode -> InitElements path triggers.
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    // Exploration: try additional names so other functions in
                    // the module get compiled along different lookup results,
                    // exercising CompileFunction / ReadLEB_u32 on each body.
                    if (!f) {
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, "main");
                        IM3Function h = NULL;
                        m3_FindFunction (&h, runtime, "_start");
                        IM3Function k = NULL;
                        m3_FindFunction (&k, runtime, "na");
                    } else {
                        // Re-entrant lookup of same function (already compiled)
                        // plus a second name to compile a sibling body.
                        IM3Function f2 = NULL;
                        m3_FindFunction (&f2, runtime, "fib");
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, "main");
                    }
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