//
//  Sibling-bug harness for wasm3 ReadLebUnsigned over-read root cause.
//  Mirrors the reference app_fuzz target's byte-to-API mapping exactly,
//  then explores additional entry points around the same parsed state.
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
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    /* ANCHOR: same path the reference harness takes to reach
                       CompileFunction -> CompileBlockStatements ->
                       Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* EXPLORE: drive the same loaded module through additional
                       function lookups so other function bodies get compiled,
                       taking different routes into the LEB readers via
                       CompileFunction / CompileBlockStatements. */
                    IM3Function f2 = NULL;
                    m3_FindFunction (&f2, runtime, "main");

                    IM3Function f3 = NULL;
                    m3_FindFunction (&f3, runtime, "_start");

                    IM3Function f4 = NULL;
                    m3_FindFunction (&f4, runtime, "");

                    /* Re-entrant lookup of the original name: second call now
                       hits the already-compiled path, exercising m3_RunStart. */
                    IM3Function f5 = NULL;
                    m3_FindFunction (&f5, runtime, "fib");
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