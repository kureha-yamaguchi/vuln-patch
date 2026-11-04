#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/* m3_GetFunctionName is declared in wasm3.h and returns const char*;
   use the public return type directly to avoid cstr_t. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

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

            /* NEW ROUTE: instead of a single fixed "fib" lookup, drive
             * m3_FindFunction with several distinct names carved from the
             * input so ForEachModule / v_FindFunction route to different
             * functions, each of which may trigger CompileFunction ->
             * CompileBlockStatements -> Compile_ExtendedOpcode -> ReadLEB.
             * After a successful lookup we call m3_GetFunctionName (an
             * uncovered function) to open a new region route, and we also
             * explicitly invoke m3_RunStart on the module handle to re-enter
             * the compile path via the start-function configuration. */

            /* Carve candidate names from the fuzz bytes. */
            char name0[32];
            {
                size_t n = size < 31 ? size : 31;
                for (size_t i = 0; i < n; ++i) {
                    uint8_t c = data[i];
                    /* keep printable identifier-ish bytes; terminate on others */
                    if (c == 0) { n = i; break; }
                    name0[i] = (char) c;
                }
                name0[n] = '\0';
            }

            static const char *fixed_names[] = {
                "fib", "main", "_start", "start", "run", "f", "memory", "table"
            };

            IM3Function f = NULL;

            /* First: the fuzzer-derived name (empty allowed; library rejects). */
            if (name0[0] != '\0') {
                if (m3_FindFunction(&f, runtime, name0) == m3Err_none && f) {
                    const char *fn = m3_GetFunctionName(f);
                    (void) fn;
                }
            }

            /* Then: a spread of fixed names to exercise multiple lookup/
             * compile re-entries along the same region. */
            for (size_t k = 0; k < sizeof(fixed_names)/sizeof(fixed_names[0]); ++k) {
                IM3Function g = NULL;
                if (m3_FindFunction(&g, runtime, fixed_names[k]) == m3Err_none && g) {
                    const char *gn = m3_GetFunctionName(g);
                    (void) gn;
                }
            }

            /* Explicitly drive the start-function path: if the module has a
             * start section (id 8), this re-enters CompileFunction ->
             * CompileBlockStatements for the start function, a distinct
             * entry into the compile/LEB region from m3_FindFunction. */
            (void) m3_RunStart(module);

        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}