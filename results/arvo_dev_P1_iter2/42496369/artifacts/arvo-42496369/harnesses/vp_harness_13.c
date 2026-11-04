//
// Harness probing ReadLebUnsigned root cause reached via InitElements
// (m3_LoadModule) and CompileFunction (m3_FindFunction).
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
                    /* Anchor: same lookup the reference harness performs.
                       InitElements already ran inside m3_LoadModule above,
                       which is the direct route the PoC exercises. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration: drive the same parsed/loaded state through
                       additional compile entry points via other function
                       lookups, reaching CompileFunction -> CompileBlockStatements
                       -> Compile_ExtendedOpcode along different names. */
                    if (!f) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, "main");
                    }
                    {
                        IM3Function h = NULL;
                        (void) m3_FindFunction (&h, runtime, "_start");
                    }
                    {
                        IM3Function h2 = NULL;
                        (void) m3_FindFunction (&h2, runtime, "");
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