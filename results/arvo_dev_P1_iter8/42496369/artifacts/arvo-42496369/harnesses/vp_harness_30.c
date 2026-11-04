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
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* ANCHOR: feed the raw PoC bytes to m3_ParseModule exactly as the
       reference harness does. This drives ParseSection_Type (id 1) and every
       other section parser over the fuzzer-provided span, hitting
       ReadLEB_u32/ReadLebUnsigned on a possibly-truncated/mis-set span. */
    IM3Module module = NULL;
    result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /* NEW ROUTE: drive m3_RunStart directly before touching
               m3_FindFunction. m3_RunStart -> CompileFunction -> ReadLEB_u32
               over o->wasm/o->wasmEnd, a code-span the same unchecked-span
               assumption applies to, reached through an entry no accepted
               harness calls in this order. This exercises the start-function
               compile path even when no named export is present. */
            (void) m3_RunStart (module);

            /* Then take the PoC's own anchor entry: find & compile "fib",
               keeping the recorded crash path alive on the vulnerable build. */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "fib");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}