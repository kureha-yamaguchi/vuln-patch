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
                    /* Anchor: same path the reference harness takes.
                     * m3_FindFunction -> CompileFunction -> CompileBlockStatements
                     * -> Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration: drive the same parsed/loaded state into
                     * additional compile paths by resolving other function
                     * names. Each lookup that matches an uncompiled function
                     * re-enters CompileFunction -> CompileBlockStatements and
                     * can reach the extended-opcode / InitElements LEB reader
                     * along a different function body. */
                    static const char * const names[] = {
                        "main", "_start", "start", "test", "na", "f", "fib2"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Also feed a name carved directly from the fuzz input,
                     * so mutations can steer which function gets compiled. */
                    {
                        size_t nlen = size;
                        if (nlen > 32) nlen = 32;
                        char *nm = (char *) malloc (nlen + 1);
                        if (nm) {
                            memcpy (nm, data, nlen);
                            /* keep it a plausible C string: stop at first NUL */
                            nm[nlen] = '\0';
                            IM3Function h = NULL;
                            m3_FindFunction (&h, runtime, nm);
                            free (nm);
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