//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//  Anchors exactly on the reference harness byte-to-API mapping, then explores.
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

    /* ---- ANCHOR: identical byte-to-API mapping as reference harness ---- */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    /* Main anchor path: triggers CompileFunction ->
                       CompileBlockStatements -> Compile_ExtendedOpcode ->
                       InitElements -> ReadLEB_u32 -> ReadLebUnsigned */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* ---- EXPLORE: drive the same loaded module through other
                       lookup names so additional functions get compiled, taking
                       different CompileBlockStatements / Compile_ExtendedOpcode
                       paths through ReadLEB_u32 / ReadLebUnsigned. ---- */
                    const char *names[] = {
                        "main", "start", "_start", "run", "a", "", "0", "f"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        m3_FindFunction (&g, runtime, names[i]);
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