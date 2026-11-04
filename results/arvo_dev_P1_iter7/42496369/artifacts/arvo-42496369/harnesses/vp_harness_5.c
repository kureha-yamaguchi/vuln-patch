#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H3: Compile_BranchTable.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_FindFunction -> CompileFunction
 *        -> CompileBlockStatements -> Compile_BranchTable via the
 *        br_table opcode (0x0E) at the end of a code body.
 *
 * Root cause under test: ReadLEB_u32 / ReadLebUnsigned advance a raw
 * pointer through [o->wasm, o->wasmEnd) with no NULL/range check beyond
 * the loop bound. Compile_BranchTable reads targetCount (an attacker-
 * controlled LEB) then loops targetCount+1 times, each iteration reading
 * a target LEB from o->wasm/o->wasmEnd. A large or truncated targetCount
 * drives repeated unguarded LEB reads past the end of a truncated code
 * body -- the same unchecked-pointer assumption as the faulting site.
 *
 * We feed the fuzz bytes to m3_ParseModule EXACTLY as the reference
 * harness does (data, size -> m3_ParseModule), preserving the PoC's
 * byte-to-API mapping so the seeded PoC remains valid. We then drive the
 * compile path with m3_FindFunction. We deliberately STOP at compilation:
 * we never m3_CallV / run the interpreter and never drive data-segment
 * eval, so unrelated runtime/exec crashes (m3_GetResultsVL, op_Const64)
 * are not reached.
 *
 * The parsed module itself owns whether a br_table opcode appears at the
 * code-body tail; the fuzzer owns targetCount and the target LEBs via
 * mutation of the PoC code section. We try a small set of candidate
 * function names to maximise the chance CompileFunction runs on the
 * fuzz-provided body.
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
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    /* Same byte-to-API mapping as the reference harness. */
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /*
             * Drive the compile path for several candidate function
             * names. m3_FindFunction -> CompileFunction -> ...
             * -> Compile_BranchTable when the code body ends with a
             * br_table opcode and an over-large / truncated targetCount.
             *
             * We stop at compilation: no m3_CallV, no interpreter run,
             * so we avoid the unrelated exec/results-path bugs.
             */
            static const char *const names[] = {
                "fib", "main", "_start", "f", "test", "run", "a"
            };
            size_t n = sizeof(names) / sizeof(names[0]);
            for (size_t i = 0; i < n; ++i) {
                IM3Function fn = NULL;
                /* Return value / fn deliberately ignored; the crash we
                 * seek is inside the compile path itself. */
                (void)m3_FindFunction(&fn, runtime, names[i]);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}