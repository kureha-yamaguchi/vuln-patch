//
//  H3 harness: Compile_BranchTable route into ReadLEB_u32 / ReadLebUnsigned.
//
//  Root cause: ReadLebUnsigned advances a raw pointer through [*io_bytes, i_end)
//  with no NULL / in-range check; callers trust the wasm window. Compile_BranchTable
//  reads targetCount via ReadLEB_u32, then loops targetCount+1 times reading a
//  target LEB each iteration from o->wasm/o->wasmEnd. A large/truncated targetCount
//  drives repeated unguarded LEB reads past the code buffer tail -> same unchecked
//  pointer-advance defect as the PoC's InitElements site, reached along a path the
//  fix did not harden (the br_table opcode 0x0E at the end of a code body).
//
//  We keep the reference harness byte-to-API mapping: the fuzz bytes ARE the wasm
//  module, passed verbatim to m3_ParseModule(data,size). We then drive compilation
//  via m3_FindFunction -> CompileFunction -> CompileBlockStatements -> Compile_BranchTable.
//
//  We deliberately do NOT run any compiled function (no m3_CallV) and do NOT rely on
//  data-segment / init-expression execution: the aim is to stay inside the compile-time
//  LEB-reader region, not the interpreter exec/eval path (op_Const64, m3_GetResultsVL),
//  which produced unrelated crashes.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Reference-harness bounds: keep the PoC a valid seed.
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        // Same byte-to-API mapping as the reference harness: raw bytes -> module.
        M3Result result = m3_ParseModule (env, &module, data, size);

        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == m3Err_none) {
                // Drive compilation. This forces CompileFunction ->
                // CompileBlockStatements, where a br_table (0x0E) opcode in the
                // code body reaches Compile_BranchTable and the unguarded
                // ReadLEB_u32 / ReadLebUnsigned reads of targetCount and targets.
                //
                // We try several candidate names so the fuzzer can drive compilation
                // regardless of the exported name present in the mutated module.
                // We intentionally do NOT execute any found function (no m3_CallV):
                // staying compile-side keeps crashes attributable to the LEB-reader
                // region rather than the interpreter exec path.
                static const char * const names[] = {
                    "fib", "main", "f", "_start", "test", "run", "a"
                };
                for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
                    IM3Function fn = NULL;
                    (void) m3_FindFunction (&fn, runtime, names[i]);
                    // No execution; just compilation via m3_FindFunction.
                }
            } else {
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);

    return 0;
}