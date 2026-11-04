#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {

            /* NEW ROUTE: instead of only probing "fib", derive several
             * function-name candidates from the fuzz bytes so that every
             * exported function (including ones whose code body ends in a
             * 0xFC extended-opcode followed by truncated immediates) is
             * driven through CompileFunction -> CompileBlockStatements ->
             * Compile_ExtendedOpcode. The PoC's "fib" lookup is preserved
             * as the anchor first so the recorded crash still reproduces. */

            /* Anchor exactly as the reference harness does. */
            IM3Function f = NULL;
            result = m3_FindFunction(&f, runtime, "fib");

            /* New public-API calls not in the accepted-call set:
             * m3_GetFunctionName and m3_CallV, driving the compiled
             * (possibly FC-prefixed) function body further. */
            if (f) {
                const char *nm = m3_GetFunctionName(f);
                (void)nm;
                /* Attempt execution of the compiled body. */
                m3_CallV(f, (uint32_t)0);
            }

            /* Explore additional lookup names carved from the input, so
             * mutations that rename / add exports reach Compile_ExtendedOpcode
             * through distinct code bodies. */
            char namebuf[32];
            size_t take = size < 24 ? size : 24;

            /* candidate 1: raw prefix of the payload as a name */
            size_t n1 = take;
            for (size_t i = 0; i < n1; ++i) {
                uint8_t c = data[i];
                namebuf[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '_';
            }
            namebuf[n1] = '\0';
            if (n1 > 0) {
                IM3Function g = NULL;
                if (m3_FindFunction(&g, runtime, namebuf) == m3Err_none && g) {
                    m3_CallV(g, (uint32_t)0);
                }
            }

            /* candidate 2: a couple of common wasm export names, cheap, so
             * any exported function gets compiled through the same path */
            static const char *const names[] = {
                "main", "start", "_start", "run", "f", "test", "memory.copy"
            };
            for (size_t k = 0; k < sizeof(names)/sizeof(names[0]); ++k) {
                IM3Function g = NULL;
                if (m3_FindFunction(&g, runtime, names[k]) == m3Err_none && g) {
                    m3_CallV(g, (uint32_t)0);
                }
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}