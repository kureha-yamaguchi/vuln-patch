//
//  Wasm3 fuzz harness - root-cause exploration for ReadLebUnsigned SEGV
//

#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* Try a few different exported-function lookups so that m3_FindFunction ->
 * CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode ->
 * InitElements-style LEB reads are exercised along more than one route.
 * The actual names present in the module are not known; m3_FindFunction
 * iterates modules and compiles the matched function, so trying several
 * candidate names opens distinct compile entry points without disturbing
 * the PoC's primary route (which is reached by LoadModule + FindFunction). */
static const char * const kNames[] = {
    "fib",      /* reference-harness name (keeps the PoC anchor) */
    "main",
    "_start",
    "start",
    "f",
    "",         /* empty name */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    /* Mirror the reference harness bounds exactly so the PoC remains valid. */
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        /* SAME byte-to-API mapping as the reference harness: pass (data,size)
         * straight to m3_ParseModule, no prefix, no re-encoding. This is what
         * makes the recorded PoC a valid seed. */
        result = m3_ParseModule (env, &module, data, size);

        if (module) {
            result = m3_LoadModule (runtime, module);

            if (result == 0) {
                /* module is owned by the runtime now.
                 * Primary anchor route: FindFunction("fib") -> CompileFunction.
                 * Exploration: drive the same loaded/parsed module state through
                 * CompileFunction via several distinct name lookups. Each match
                 * triggers a fresh compile pass (CompileBlockStatements ->
                 * Compile_ExtendedOpcode -> InitElements-style ReadLEB_u32),
                 * and once compiled, m3_RunStart may also fire via FindFunction. */
                for (size_t i = 0; i < sizeof(kNames)/sizeof(kNames[0]); ++i)
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, kNames[i]);
                    /* If a function was found and compiled, try to re-find it:
                     * re-entrant lookup of an already-compiled function takes a
                     * different branch (skips CompileFunction, may hit m3_RunStart). */
                    if (f) {
                        IM3Function f2 = NULL;
                        (void) m3_FindFunction (&f2, runtime, kNames[i]);
                    }
                }
            } else {
                /* LoadModule failed to adopt the module: we still own it. */
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);

    return 0;
}