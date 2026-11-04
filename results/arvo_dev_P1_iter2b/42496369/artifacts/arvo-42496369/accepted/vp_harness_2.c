#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/* Public API declarations we rely on (present in wasm3.h):
 * m3_NewEnvironment, m3_NewRuntime, m3_ParseModule, m3_LoadModule,
 * m3_RunStart, m3_FindFunction, m3_FreeModule, m3_FreeRuntime,
 * m3_FreeEnvironment.
 *
 * Route rationale:
 *   The known SEGV originates in ReadLebUnsigned, reached through the
 *   element/data-segment initialisation that m3_LoadModule performs
 *   (InitElements -> ReadLEB_u32 -> ReadLebUnsigned), and separately
 *   through compilation (CompileFunction -> CompileBlockStatements ->
 *   Compile_ExtendedOpcode -> InitElements path).
 *
 *   The accepted harness drove this via m3_FindFunction("fib").
 *   This harness instead:
 *     (1) parses + loads the module (keeps InitElements as the anchor
 *         that reproduces the LEB-underrun root cause), then
 *     (2) opens a NEW route by calling m3_RunStart(module) — which the
 *         accepted harnesses never call. m3_RunStart drives CompileFunction
 *         on the module's start function and executes it, reaching the same
 *         LEB readers through a different entry path.
 *     (3) only then falls back to a FindFunction over several candidate
 *         names, broadening the compile-path coverage.
 *
 *   The same fuzzed bytes flow through every stage, so the recorded PoC
 *   remains a valid seed and the fuzzer's mutations explore the new path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's bytes-to-API mapping intact:
     * pass (data, size) straight into m3_ParseModule. */
    if (size < 8 || size > 256 * 1024) {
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
            /* module is now owned by the runtime */

            /* NEW ROUTE: drive the start-function path. m3_RunStart will
             * compile and execute the module's start function if present,
             * reaching CompileFunction/CompileBlockStatements and the LEB
             * readers along a path the accepted harnesses never take. */
            (void) m3_RunStart(module);

            /* Broaden compile coverage: try to find and compile several
             * plausible exported function names. Each FindFunction that
             * resolves triggers CompileFunction -> CompileBlockStatements,
             * exercising the same ReadLEB_u32/ReadLebUnsigned machinery. */
            static const char *const names[] = {
                "fib", "main", "_start", "start", "run", "f", "test"
            };
            for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
                IM3Function fn = NULL;
                (void) m3_FindFunction(&fn, runtime, names[i]);
                /* no call-with-args: compilation alone is the target region */
            }
        } else {
            /* load failed: module not transferred to runtime, free it */
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}