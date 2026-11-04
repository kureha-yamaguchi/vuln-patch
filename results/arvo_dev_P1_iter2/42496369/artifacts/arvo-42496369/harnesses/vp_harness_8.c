#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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
                    /* Explore: try several function names so that
                     * ForEachModule / v_FindFunction finds a match on
                     * whatever export the module declares, driving us into
                     * CompileFunction -> CompileBlockStatements ->
                     * Compile_ExtendedOpcode -> InitElements/ReadLEB_u32. */
                    static const char * const names[] = {
                        "fib", "main", "_start", "f", "a",
                        "run", "start", "test", "e", "g"
                    };
                    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function f = NULL;
                        m3_FindFunction (&f, runtime, names[i]);
                        if (f) {
                            break;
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

    return 0;
}