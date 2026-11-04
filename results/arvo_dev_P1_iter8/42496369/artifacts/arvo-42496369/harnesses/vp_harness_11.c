#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H5: Compile_Call — drive m3_FindFunction -> CompileFunction ->
 * CompileBlockStatements dispatching a call opcode (0x10) near body end,
 * so Compile_Call reaches ReadLEB_u32 over o->wasm/o->wasmEnd on a
 * possibly-truncated function body span.
 *
 * New route into the region: this harness drives the parsed module through
 * m3_RunStart (not called by the reference harness among the compile path
 * before FindFunction) as an additional entry that itself calls
 * CompileFunction, exercising a different caller of the same helper.
 *
 * The reference bytes-to-API mapping is preserved: (data, size) is passed
 * straight to m3_ParseModule, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, data, size);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* New route: m3_RunStart compiles/calls the start function,
                 * reaching CompileFunction via a different caller than
                 * m3_FindFunction. */
                (void) m3_RunStart(module);

                /* Anchor route: find & compile a named function, reaching
                 * CompileBlockStatements -> Compile_Call -> ReadLEB_u32. */
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}