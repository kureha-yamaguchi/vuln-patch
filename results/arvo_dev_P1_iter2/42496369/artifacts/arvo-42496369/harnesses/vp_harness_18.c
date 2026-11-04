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
                    /* Anchor: reproduce the reference target's path exactly.
                     * m3_FindFunction -> CompileFunction -> CompileBlockStatements
                     * -> Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32
                     * -> ReadLebUnsigned.
                     * The PoC resolves a function and triggers compilation. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Explore: drive the same loaded/compiled module state
                     * through additional sibling lookups. Each FindFunction
                     * may compile a different (still-uncompiled) function,
                     * opening other routes into CompileFunction ->
                     * CompileBlockStatements -> Compile_ExtendedOpcode and
                     * through m3_RunStart -> CompileFunction for the start fn.
                     * These re-entrant compilations exercise the same
                     * ReadLEB / InitElements code with different carved
                     * element/function section bytes from mutated inputs. */
                    static const char * const names[] = {
                        "main", "start", "_start", "a", "f", "0", "", "run",
                        "test", "elem", "table"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Also derive a name from the fuzzed bytes so mutations
                     * can select arbitrary exported functions, each causing
                     * a fresh compile pass through the vulnerable region. */
                    {
                        size_t nlen = size < 32 ? size : 32;
                        char *name = (char *) malloc (nlen + 1);
                        if (name) {
                            memcpy (name, data, nlen);
                            for (size_t i = 0; i < nlen; ++i) {
                                if (name[i] == 0) name[i] = 'x';
                            }
                            name[nlen] = 0;
                            IM3Function h = NULL;
                            (void) m3_FindFunction (&h, runtime, name);
                            free (name);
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