//
//  Wasm3 fuzz harness — root-cause variant analysis for ReadLebUnsigned OOB read
//  reached via CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode
//  -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    /* Keep the reference harness byte-to-API mapping EXACTLY. */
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
                    /* Anchor: identical to the reference target. This drives
                       m3_FindFunction -> CompileFunction -> CompileBlockStatements
                       -> Compile_ExtendedOpcode -> InitElements -> ReadLEB_u32
                       -> ReadLebUnsigned, which is the recorded crash path. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration around the anchor: the same parsed+loaded
                       module state is driven through additional function-name
                       lookups.  Each distinct name that resolves forces a
                       separate CompileFunction pass over a (possibly different)
                       function body, opening more routes into the LEB readers
                       and the extended-opcode compiler without re-encoding the
                       PoC bytes. Names are harmless if they don't resolve. */
                    static const char * const names[] = {
                        "main", "start", "_start", "run", "f", "f0", "f1",
                        "test", "memory", "table", "init", "func", "a", "b",
                        "fib2", "call", "exec", "0", "1", "2"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Re-entrant lookup of the original name: if the first
                       lookup compiled (or half-compiled) a function and left
                       module state inconsistent, a second pass re-exercises
                       CompileFunction over it. */
                    {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, "fib");
                    }
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    return 0;
}