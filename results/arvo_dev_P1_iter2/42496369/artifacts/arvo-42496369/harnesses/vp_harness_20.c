//
// Variant-analysis harness for wasm3 ReadLebUnsigned root cause.
// Keeps the reference harness byte->API mapping EXACTLY, then explores
// around the anchor by re-driving the parsed module through additional
// public API entry points (sibling function names, re-entrant use).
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
                    /* ANCHOR: exactly the reference mapping — compile "fib". */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* EXPLORE: drive the same loaded/compiled module state
                     * through additional lookups so CompileFunction ->
                     * CompileBlockStatements -> Compile_ExtendedOpcode ->
                     * InitElements-style LEB reads are exercised for more
                     * function bodies than just "fib". Each distinct name
                     * resolves (or fails) over ForEachModule and, when found,
                     * compiles a different function body through the same
                     * ReadLEB_u32/ReadLebUnsigned path. */
                    static const char * const names[] = {
                        "main", "_start", "start", "run", "test",
                        "f", "g", "func", "a", "b", "0", "1", "na"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, names[i]);
                    }

                    /* Re-entrant: look up "fib" again; if already compiled this
                     * is cheap, otherwise it re-enters the compile path. */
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