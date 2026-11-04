#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Route goal: reach ReadLebUnsigned / ReadLEB_u32 via the element-segment
 * initialization (InitElements, called from m3_LoadModule) AND via the
 * function-compilation path driven explicitly through m3_RunStart and
 * m3_FindFunction over multiple candidate names.
 *
 * The anchored mapping (same as the reference harness): (data,size) are
 * handed verbatim to m3_ParseModule.  We then diverge: instead of only
 * looking up "fib", we exercise m3_RunStart (a public entry point not
 * covered by the accepted harnesses) which triggers CompileFunction for
 * the module's start function, and we also look up several candidate
 * function names so the fuzzer can steer compilation of different bodies.
 */

static const char *const kNames[] = {
    "fib", "main", "_start", "start", "run", "f", "a", "test",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /* NEW ROUTE: run the start function explicitly.  m3_RunStart
             * calls CompileFunction for the module start function, driving
             * CompileBlockStatements -> Compile_ExtendedOpcode -> ... and,
             * separately, InitElements already ran during m3_LoadModule.
             * This exercises a public entry point not covered by the
             * accepted harnesses. */
            (void) m3_RunStart (module);

            /* Drive compilation of several named functions so the fuzzer
             * can steer different function bodies through CompileFunction
             * (which reads code-size and locals via ReadLEB_u32). */
            for (size_t i = 0; i < sizeof(kNames)/sizeof(kNames[0]); ++i) {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, kNames[i]);
            }

            /* Also allow a fuzzer-chosen name carved from the tail bytes,
             * so mutation can reach arbitrary export names. */
            if (size > 16) {
                size_t nameLen = size - 16;
                if (nameLen > 64) nameLen = 64;
                char *name = (char *) malloc (nameLen + 1);
                if (name) {
                    memcpy (name, data + 16, nameLen);
                    /* keep it printable-ish and NUL terminated */
                    for (size_t j = 0; j < nameLen; ++j) {
                        if (name[j] == 0) name[j] = 'x';
                    }
                    name[nameLen] = 0;
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, name);
                    free (name);
                }
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}