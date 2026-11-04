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
                    /* Anchor: same lookup the reference harness performs.
                     * This drives CompileFunction -> CompileBlockStatements ->
                     * Compile_ExtendedOpcode -> ... -> ReadLebUnsigned, which is
                     * the crash path from the PoC. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Exploration: try to compile *every* exported/named
                     * function we can name, so that the same under-hardened
                     * LEB/compile machinery is exercised through more routes.
                     * Each lookup that resolves triggers CompileFunction on a
                     * distinct function body, varying the state the PoC reaches
                     * ReadLebUnsigned in. */
                    static const char * const names[] = {
                        "main", "_start", "start", "test", "f", "g",
                        "func", "run", "init", "memory", "table",
                        "a", "b", "c", "0", "1"
                    };
                    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Also derive a name directly from the fuzz bytes so the
                     * fuzzer can steer toward a real export name present in a
                     * mutated module, opening the compile path for functions
                     * the hard-coded list misses. */
                    {
                        size_t nlen = size < 31 ? size : 31;
                        char namebuf[32];
                        for (size_t i = 0; i < nlen; ++i) {
                            unsigned char ch = data[i];
                            /* keep it a printable, NUL-free name */
                            if (ch == 0) ch = '_';
                            namebuf[i] = (char) ch;
                        }
                        namebuf[nlen] = '\0';
                        IM3Function h = NULL;
                        m3_FindFunction (&h, runtime, namebuf);
                    }

                    /* Re-entrant lookup of the anchor name after the other
                     * compilations have mutated runtime/compilation state. */
                    {
                        IM3Function f2 = NULL;
                        m3_FindFunction (&f2, runtime, "fib");
                    }
                } else {
                    m3_FreeModule (module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    (void) result;
    return 0;
}