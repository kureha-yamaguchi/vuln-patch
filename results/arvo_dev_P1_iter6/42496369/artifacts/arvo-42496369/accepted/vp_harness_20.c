#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H1: InitElements via m3_LoadModule, raw-byte mapping preserved so the
 * recorded PoC still reaches ReadLebUnsigned through InitElements during load.
 *
 * New route: after a successful load we drive the same parsed module through
 * m3_RunStart (not called by the reference harness, which only uses
 * m3_FindFunction). m3_RunStart -> CompileFunction exercises the same
 * unchecked-cursor region through a distinct public entry point before the
 * anchored FindFunction call that reproduces the known compile path.
 */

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
    if (runtime) {
        IM3Module module = NULL;

        /* Exact byte-to-API mapping from the reference harness: raw bytes. */
        result = m3_ParseModule (env, &module, data, size);

        if (module) {
            /* Anchor: m3_LoadModule runs InitElements over the element
             * section cursor/end stored during parse -- the PoC's own site. */
            result = m3_LoadModule (runtime, module);

            if (result == 0) {
                /* New route #1: m3_RunStart drives the loaded module through
                 * CompileFunction of the start function, a public entry the
                 * reference harness never calls. Reaches the same cursor
                 * region (CompileFunction -> CompileBlockStatements ->
                 * ReadLEB_u32) over o->wasm/o->wasmEnd. runtime owns module
                 * now, so do not free it here. */
                (void) m3_RunStart (module);

                /* Anchor retained: FindFunction compile path, same as the
                 * reference harness, so the PoC still reproduces its known
                 * trace if RunStart did not already exercise it. */
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "fib");
            } else {
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);

    return 0;
}