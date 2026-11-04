//
//  Wasm3 fuzz harness — root-cause variant analysis for the ReadLebUnsigned /
//  InitElements SEGV reached through m3_FindFunction -> CompileFunction.
//
//  Keeps the reference harness's exact byte-to-API mapping for the PoC:
//      m3_ParseModule(env, &module, data, size);
//      m3_LoadModule(runtime, module);
//      m3_FindFunction(&f, runtime, "fib");
//  and explores around it by also probing additional function names and
//  re-running start, which drive the same parsed module state back through
//  CompileFunction / CompileBlockStatements / Compile_ExtendedOpcode ->
//  InitElements -> ReadLEB_u32 -> ReadLebUnsigned along sibling call paths.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        /* EXACT reference mapping: raw (data,size) handed to the parser. */
        result = m3_ParseModule (env, &module, data, size);

        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                /* Primary anchor — identical to the reference harness. */
                IM3Function f = NULL;
                result = m3_FindFunction (&f, runtime, "fib");

                /* Exploration: drive the SAME loaded module state back into
                 * CompileFunction via different lookups.  Each distinct name
                 * can resolve to a different (not-yet-compiled) function and
                 * re-enter CompileBlockStatements -> Compile_ExtendedOpcode.
                 * m3_FindFunction is a public, re-entrant entry point. */
                static const char * const names[] = {
                    "main", "start", "_start", "run", "test",
                    "f", "g", "a", "b", "init", "func", "export"
                };
                for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                    IM3Function fn = NULL;
                    (void) m3_FindFunction (&fn, runtime, names[i]);
                }

                /* Also derive a name directly from the fuzzed bytes so the
                 * mutator can steer lookups toward real export names present
                 * in the module (the PoC tail contains "na"). */
                {
                    size_t n = size < 32 ? size : 32;
                    char *name = (char *) malloc (n + 1);
                    if (name) {
                        memcpy (name, data, n);
                        /* keep only a plausible identifier prefix */
                        size_t j = 0;
                        for (; j < n; ++j) {
                            unsigned char c = (unsigned char) name[j];
                            if (!((c >= 'a' && c <= 'z') ||
                                  (c >= 'A' && c <= 'Z') ||
                                  (c >= '0' && c <= '9') ||
                                  c == '_')) {
                                break;
                            }
                        }
                        name[j] = '\0';
                        if (j > 0) {
                            IM3Function fn = NULL;
                            (void) m3_FindFunction (&fn, runtime, name);
                        }
                        free (name);
                    }
                }
            } else {
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);

    return 0;
}