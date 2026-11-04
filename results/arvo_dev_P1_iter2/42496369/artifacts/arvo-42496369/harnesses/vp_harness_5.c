//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//  Mirrors the reference fuzzer's byte-to-API mapping EXACTLY so the
//  recorded PoC remains valid, then explores additional entry points.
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
                    /* Anchor: same lookup the reference harness performs.
                     * This drives m3_FindFunction -> CompileFunction ->
                     * CompileBlockStatements -> Compile_ExtendedOpcode ->
                     * (via InitElements path during load / compile) ->
                     * ReadLEB_u32 -> ReadLebUnsigned. */
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");

                    /* Explore: try sibling function names to reach other
                     * functions in the module whose compilation walks the
                     * same ReadLEB_u32/ReadLebUnsigned paths with different
                     * body bytes. These cost nothing extra for the anchor
                     * PoC (which exports/looks-up differently) but open new
                     * routes under mutation. */
                    static const char * const names[] = {
                        "main", "_start", "f", "a", "test", "run", "start"
                    };
                    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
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