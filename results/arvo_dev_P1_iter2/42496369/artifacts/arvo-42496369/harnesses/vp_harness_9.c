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
                    /* Explore several function-name lookups so that
                       m3_FindFunction -> CompileFunction -> CompileBlockStatements
                       -> Compile_ExtendedOpcode -> InitElements/ReadLEB paths get
                       driven regardless of what name the module actually exports. */
                    IM3Function f = NULL;
                    m3_FindFunction (&f, runtime, "fib");

                    f = NULL;
                    m3_FindFunction (&f, runtime, "main");

                    f = NULL;
                    m3_FindFunction (&f, runtime, "_start");

                    f = NULL;
                    m3_FindFunction (&f, runtime, "");

                    /* Also iterate exported functions by index and compile each,
                       opening the compile path for functions whose name we don't
                       know, driving ReadLEB / extended-opcode frames deeper. */
                    int32_t idx = 0;
                    while (idx < 64) {
                        IM3Function fi = m3_GetFunctionByIndex (runtime, (uint32_t) idx);
                        if (!fi)
                            break;
                        m3_CompileModule (module); /* no-op/compat if present */
                        idx++;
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