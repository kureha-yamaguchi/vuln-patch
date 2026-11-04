#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7: Compile_BranchTable.
 *
 * Root cause: ReadLEB_u32 / ReadLebUnsigned advance and dereference the
 * code-span pointer (o->wasm / o->wasmEnd) with only the loose `ptr < i_end`
 * guard. Compile_BranchTable reads a target-count via ReadLEB_u32 then loops
 * that many times calling ReadLEB_u32 again over o->wasm/o->wasmEnd. A large
 * declared count over a short/truncated function body makes those repeated
 * reads walk off the span with no validation.
 *
 * Route taken that no accepted harness has used: we drive the *same* fuzzed
 * bytes through m3_FindFunction/CompileFunction so a function body containing
 * a br_table (0x0E) opcode is compiled, exercising Compile_BranchTable.
 *
 * Anchor: we feed (data, size) to m3_ParseModule exactly like the reference
 * harness (no re-encode, no prefix), so the recorded PoC remains a valid seed
 * and still reaches the known site; the exploration lives in the extra
 * route-in call (m3_RunStart) and the different function-name lookups we drive.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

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

        /* Same byte-to-API mapping as the reference harness: whole buffer. */
        result = m3_ParseModule(env, &module, data, size);

        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /*
                 * Drive compilation of several candidate function names so that
                 * whatever function body the fuzzer shapes (one containing a
                 * br_table 0x0E opcode) gets compiled, reaching
                 * Compile_BranchTable -> ReadLEB_u32 -> ReadLebUnsigned.
                 *
                 * We avoid touching m3_GetErrorInfo / error-string formatting
                 * (the unrelated __asan_memcpy path); we only inspect the
                 * M3Result pointer identity, never copy error info.
                 */
                static const char *const names[] = {
                    "fib", "main", "_start", "f", "test", "run"
                };
                for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
                    IM3Function fn = NULL;
                    M3Result fr = m3_FindFunction(&fn, runtime, names[i]);
                    (void) fr;
                    (void) fn;
                }

                /*
                 * New route-in not used by accepted harnesses with this shape:
                 * m3_RunStart forces compilation of the module's start function
                 * if any, another CompileFunction entry into the same code-span
                 * LEB readers.
                 */
                M3Result sr = m3_RunStart(module);
                (void) sr;
            } else {
                m3_FreeModule(module);
            }
        }

        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);
    return 0;
}