#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H4: CompileLocals (ReadLEB_u32) sibling probe.
 *
 * Root cause: ReadLebUnsigned trusts the caller-supplied (io_bytes, i_end)
 * pointer pair as its only loop bound. CompileLocals reads local-count and
 * local-type LEBs from o->wasm/o->wasmEnd, trusting the function body range
 * computed during parse. A function with a local-count declaration but a
 * truncated / inconsistent body range advances o->wasm past o->wasmEnd and
 * the same unbounded pointer read fires.
 *
 * New route vs. accepted harnesses: those only compile a single function
 * named "fib". Here we compile EVERY function in the module via
 * m3_CompileModule (a public entry that walks all function bodies through
 * CompileFunction -> CompileLocals), and additionally drive m3_RunStart,
 * so mutated modules with any function layout get their local declarations
 * exercised regardless of export/name.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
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

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {

            /* NEW ROUTE: compile every function in the module.
             * This walks all function bodies through CompileFunction ->
             * CompileLocals, driving each body's local-count / local-type
             * LEB reads (ReadLEB_u32 -> ReadLebUnsigned) against whatever
             * body range the parser computed -- including inconsistent /
             * truncated ranges produced by mutated input. */
            result = m3_CompileModule (module);

            /* Anchor: also drive the start function (another route into
             * CompileFunction) so a module with a start section reaches
             * compilation even if m3_CompileModule stopped early. */
            if (result == m3Err_none) {
                (void) m3_RunStart (module);
            }

            /* Keep the original single-function lookup path too, so the
             * recorded PoC's compile route is still reachable, and probe
             * a few additional names so differently-named mutated functions
             * also get compiled via CompileLocals. */
            static const char * const names[] = {
                "fib", "main", "_start", "f", "test", "0", "a"
            };
            for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                IM3Function fn = NULL;
                (void) m3_FindFunction (&fn, runtime, names[i]);
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}