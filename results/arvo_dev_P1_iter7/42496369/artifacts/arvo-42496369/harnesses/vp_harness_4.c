#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H3: drive Compile_BranchTable via the compile path.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> m3_LoadModule
 *        -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *        -> Compile_BranchTable -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * Byte-to-API mapping is identical to the reference fuzzer target, so the
 * recorded PoC remains a valid seed. The only divergence from the reference
 * harness is that we probe MULTIPLE function names (so a br_table body under
 * any exported function name gets compiled), and we deliberately DO NOT run
 * any function via m3_CallV / m3_Call* — execution surfaces unrelated runtime
 * faults (m3_GetResultsVL) that are not the LEB-reader root cause. We stop at
 * compilation, where Compile_BranchTable reads targetCount + (targetCount+1)
 * target LEBs from o->wasm/o->wasmEnd with no re-check beyond ReadLebUnsigned
 * itself. A large/truncated targetCount at the tail of a code body walks the
 * unchecked pointer past the buffer inside ReadLebUnsigned.
 */

static const char * const kNames[] = {
    "fib",       /* keep the PoC-compatible name first */
    "main",
    "_start",
    "f",
    "start",
    "a",
    "run",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same gate as the reference target: keep the PoC a valid seed. */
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
    /* EXACT byte-to-API mapping from the reference harness. */
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /*
             * Compile exported/named functions WITHOUT ever executing them.
             * m3_FindFunction triggers CompileFunction for an uncompiled
             * match, which drives CompileBlockStatements and, on a br_table
             * (0x0E) opcode, Compile_BranchTable -> ReadLEB_u32 for the
             * targetCount and each target. We try several plausible names so
             * the compile path runs even when the body is attached to a
             * function not named "fib".
             *
             * No m3_CallV / m3_Call here: running the compiled code reaches
             * the interpreter/results path, which is a different (unrelated)
             * defect from the compile-time LEB-reader root cause this set
             * targets.
             */
            for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); ++i) {
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, kNames[i]);
                /* Intentionally do not invoke f. */
            }
        } else {
            /* Not loaded: module is still owned by us, free it. */
            m3_FreeModule(module);
        }
        /* If loaded, the runtime owns the module; do not free it here. */
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}