#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the ReadLebUnsigned / ReadLEB_u32 SEGV reached via
 * InitElements (during m3_LoadModule) and via CompileFunction (during
 * m3_FindFunction).  The underlying issue: LEB reads consume a
 * (bytes, end) cursor pair that can be driven past valid memory because
 * section/segment bookkeeping does not keep the cursor and its end bound
 * consistent.
 *
 * The reference harness drives only m3_FindFunction(runtime,"fib").
 * This harness instead:
 *   - loads the fuzzed module (hitting InitElements / the element section
 *     LEB path on load, same as the recorded PoC), then
 *   - enumerates EVERY exported function by name via
 *     m3_GetFunctionName / m3_FindFunction, forcing CompileFunction for
 *     each of them (not just one hard-coded name), and
 *   - explicitly drives m3_RunStart, a sibling entry into CompileFunction
 *     that the accepted harnesses do not exercise after a direct call.
 *
 * All calls are public wasm3.h API; (data,size) is passed to
 * m3_ParseModule unchanged, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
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

    if (module && result == m3Err_none) {
        /* This load drives InitElements -> ReadLEB_u32 -> ReadLebUnsigned
         * on the element section, the exact path the recorded PoC takes. */
        result = m3_LoadModule (runtime, module);

        if (result == m3Err_none) {
            /* Alternate route into CompileFunction: compile+run the start
             * function if the module declares one. */
            (void) m3_RunStart (module);

            /* Enumerate every exported function and force each one through
             * CompileFunction -> CompileBlockStatements -> ReadLEB_u32,
             * rather than relying on a single hard-coded name.  Use the
             * public name lookup so each compiled function is a distinct
             * route into the touched region. */
            for (uint32_t i = 0; ; ++i)
            {
                IM3Function fn = NULL;
                M3Result fr = m3_GetTableFunction (&fn, module, i);
                if (fr != m3Err_none || fn == NULL)
                    break;

                const char *name = m3_GetFunctionName (fn);
                if (name && name[0]) {
                    IM3Function found = NULL;
                    (void) m3_FindFunction (&found, runtime, name);
                }

                if (i > 4096) /* bound work */
                    break;
            }

            /* Also try a handful of plausible export names directly to
             * reach m3_FindFunction -> CompileFunction even when table
             * enumeration yields nothing. */
            {
                static const char *names[] = {
                    "main", "fib", "_start", "run", "start", "f", "test"
                };
                for (size_t n = 0; n < sizeof(names)/sizeof(names[0]); ++n) {
                    IM3Function found = NULL;
                    (void) m3_FindFunction (&found, runtime, names[n]);
                }
            }
        } else {
            /* LoadModule took ownership only on success; free on failure. */
            m3_FreeModule (module);
        }
    } else if (module) {
        m3_FreeModule (module);
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}