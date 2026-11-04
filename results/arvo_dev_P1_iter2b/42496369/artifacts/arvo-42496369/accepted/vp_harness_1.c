//
//  Sibling-bug harness for wasm3 ReadLebUnsigned over-read root cause.
//  Drives parsed modules through m3_LoadModule (InitElements path) and
//  m3_FindFunction/CompileFunction, varying the looked-up function name so
//  that compilation of arbitrary functions (CompileBlockStatements ->
//  Compile_ExtendedOpcode -> InitElements-style LEB reads) is exercised.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    // Carve a small "name selector" byte from the tail so the PoC bytes that
    // form the wasm module stay intact at the front (anchor preserved).
    // The module itself is (data, size) exactly as the reference harness.
    uint8_t selector = data[size - 1];

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        // Same bytes-to-API mapping as the reference harness: raw (data,size).
        M3Result result = m3_ParseModule(env, &module, data, size);

        if (module) {
            result = m3_LoadModule(runtime, module);

            if (result == 0) {
                // Module now owned by runtime. Exercise the compile path
                // through several function names. m3_FindFunction triggers
                // CompileFunction -> CompileBlockStatements for a matched
                // function, and (for modules with a start function) m3_RunStart.
                static const char *const names[] = {
                    "fib", "main", "start", "_start", "run", "f", "test",
                };
                const size_t numNames = sizeof(names) / sizeof(names[0]);

                // Deterministically pick a primary name from the input, but
                // also sweep all names so varied functions get compiled.
                size_t primary = selector % numNames;

                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, names[primary]);

                for (size_t i = 0; i < numNames; ++i) {
                    IM3Function g = NULL;
                    (void) m3_FindFunction(&g, runtime, names[i]);
                }

                // Also try a name carved directly from the fuzz input, to let
                // mutations reach arbitrary exported function names.
                size_t nameLen = size / 4;
                if (nameLen > 0 && nameLen < 64) {
                    char *dyn = (char *) malloc(nameLen + 1);
                    if (dyn) {
                        memcpy(dyn, data, nameLen);
                        // sanitize to printable to form a plausible name
                        for (size_t i = 0; i < nameLen; ++i) {
                            char c = dyn[i];
                            if (c == 0) c = '_';
                            dyn[i] = c;
                        }
                        dyn[nameLen] = '\0';

                        IM3Function h = NULL;
                        (void) m3_FindFunction(&h, runtime, dyn);
                        free(dyn);
                    }
                }
            } else {
                m3_FreeModule(module);
            }
        }

        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);
    return 0;
}