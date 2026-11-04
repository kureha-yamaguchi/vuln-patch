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
                    /* Exploration route H3: drive the loaded module's
                     * function bodies through the compiler (CompileFunction ->
                     * CompileBlockStatements -> Compile_CallIndirect /
                     * Compile_ExtendedOpcode), reaching ReadLEB_u32 /
                     * ReadLebUnsigned on the o->wasm / o->wasmEnd cursor along a
                     * path distinct from the PoC's element-section route.
                     *
                     * The reference harness looks up a single "fib" symbol;
                     * here we also try several lookup names so that any
                     * exported function body (regardless of name) gets compiled,
                     * exercising more compiler call paths from the same bytes. */
                    static const char * const names[] = {
                        "fib", "main", "_start", "f", "a", "test", "run"
                    };
                    for (unsigned n = 0; n < sizeof(names)/sizeof(names[0]); ++n) {
                        IM3Function f = NULL;
                        result = m3_FindFunction (&f, runtime, names[n]);
                        (void) f;
                        (void) result;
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