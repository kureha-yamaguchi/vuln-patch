#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* Keep the reference harness's byte-to-API mapping EXACTLY so the
     * recorded PoC still flows into m3_ParseModule unmodified. */
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        result = m3_ParseModule (env, &module, data, size);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                /*
                 * NEW ROUTE (H4): instead of only looking up "fib", carve a
                 * function name out of the fuzz input and try several names.
                 * Each successful lookup drives CompileFunction on a DIFFERENT
                 * function-body code-section span (io_function->wasm /
                 * io_function->wasmEnd), so ReadLEB_u32 is exercised over many
                 * distinct, possibly mis-sized spans rather than just one.
                 *
                 * This reaches CompileFunction through m3_FindFunction with
                 * multiple/parametrised names -- a call path the accepted
                 * harnesses (which only probe "fib") never take.
                 */

                /* 1) the PoC-compatible anchor name first */
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, "fib");
                }

                /* 2) a name carved directly from the fuzzer bytes, so mutation
                 *    of the input steers which function body gets compiled. */
                {
                    char name[32];
                    size_t n = size < (sizeof(name) - 1) ? size : (sizeof(name) - 1);
                    for (size_t i = 0; i < n; ++i) {
                        uint8_t c = data[i];
                        /* keep it a plausible identifier-ish string */
                        if (c == 0) c = 1;
                        name[i] = (char) c;
                    }
                    name[n] = '\0';

                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, name);
                }

                /* 3) a small spread of common export names to maximise the
                 *    chance of matching an exported function and thereby
                 *    forcing CompileFunction on its body span. */
                {
                    static const char *const names[] = {
                        "main", "_start", "start", "f", "g", "run",
                        "test", "a", "b", "init", "memory", "table"
                    };
                    unsigned nn = (unsigned)(sizeof(names)/sizeof(names[0]));
                    for (unsigned i = 0; i < nn; ++i) {
                        IM3Function f = NULL;
                        (void) m3_FindFunction (&f, runtime, names[i]);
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