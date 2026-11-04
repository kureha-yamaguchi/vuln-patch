//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//  Anchors on the reference fuzzer's exact byte-to-API mapping, then
//  explores additional FindFunction call paths to drive the parsed
//  module deeper into CompileFunction / InitElements / ReadLEB_u32.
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
                    /* Anchor: reference harness mapping — look up "fib". */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Explore: other names may match different functions in
                     * the module, driving CompileFunction -> CompileBlockStatements
                     * -> Compile_ExtendedOpcode -> InitElements/ReadLEB_u32 along
                     * paths the "fib" lookup does not reach. */
                    static const char * const names[] = {
                        "main", "_start", "f", "a", "start", "run", "test",
                        "", "func", "0"
                    };
                    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                        IM3Function g = NULL;
                        (void) m3_FindFunction (&g, runtime, names[i]);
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