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
                    /* Anchor: same path as the reference harness.
                     * The recorded PoC crashes inside CompileFunction ->
                     * CompileBlockStatements -> Compile_ExtendedOpcode ->
                     * InitElements -> ReadLEB_u32 -> ReadLebUnsigned while
                     * resolving "fib". Keep this call exactly. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration: drive the same parsed/loaded module state
                     * through additional function-lookup / compilation routes.
                     * These names force CompileFunction over other functions
                     * in the module, reaching ReadLebUnsigned via other
                     * CompileBlockStatements / extended-opcode paths. */
                    static const char * const names[] = {
                        "main", "start", "_start", "run", "test",
                        "foo", "bar", "f0", "f1", "f2",
                        "table", "elem", "memory", "global", "export"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Also try function names carved from the fuzz input
                     * itself, so mutations can steer compilation into
                     * different exported functions. */
                    {
                        char namebuf[32];
                        size_t n = size < sizeof(namebuf) - 1 ? size : sizeof(namebuf) - 1;
                        memcpy(namebuf, data, n);
                        namebuf[n] = '\0';
                        /* sanitize to a plausible identifier */
                        for (size_t j = 0; j < n; ++j) {
                            unsigned char c = (unsigned char) namebuf[j];
                            if (c == '\0') { namebuf[j] = '\0'; break; }
                        }
                        IM3Function h = NULL;
                        (void) m3_FindFunction (&h, runtime, namebuf);
                    }

                    /* Re-entrant lookup of the anchor name, exercising the
                     * already-compiled path and start-function handling. */
                    {
                        IM3Function f2 = NULL;
                        (void) m3_FindFunction (&f2, runtime, "fib");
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