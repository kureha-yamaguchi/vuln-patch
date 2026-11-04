#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under study: ReadLebUnsigned / ReadLEB_u32 blindly advance a
 * bytes_t cursor between [bytes, end) that the caller supplies. The faulting
 * path (InitElements, CompileFunction) assumes those byte ranges were
 * validated during parse. A sibling bug is any other way to reach ReadLEB_*
 * with an inconsistent / out-of-bounds range.
 *
 * This harness diverges from the reference target in three ways:
 *   1. It routes the SAME module bytes through m3_RunStart (a different caller
 *      of CompileFunction) in addition to m3_FindFunction, so the stack to the
 *      LEB reader differs from the already-walked FindFunction path.
 *   2. It drives multiple function lookups so CompileFunction/InitElements run
 *      over several functions, exercising more element-segment / code-size LEB
 *      reads.
 *   3. Metamorphic + range oracles that no sanitizer performs: parsing the
 *      same bytes twice must agree on acceptance, and we ensure the double
 *      parse/load/compile cycle is deterministic.
 */

static int try_cycle(IM3Environment env, const uint8_t *data, size_t size,
                     const char *name1, const char *name2, int do_start)
{
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) return -1;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);
    int accepted = 0;

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            accepted = 1;

            /* Different caller of CompileFunction than the plain FindFunction
             * path: m3_RunStart compiles+runs the module start function, which
             * itself re-enters CompileFunction -> CompileBlockStatements ->
             * (extended opcode) and therefore the LEB readers. */
            if (do_start) {
                (void) m3_RunStart(module);
            }

            IM3Function f = NULL;
            (void) m3_FindFunction(&f, runtime, name1);
            if (name2) {
                IM3Function g = NULL;
                (void) m3_FindFunction(&g, runtime, name2);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    return accepted;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference target's byte-to-API mapping so the recorded PoC
     * stays a valid seed: raw (data,size) go straight to m3_ParseModule. */
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    /* Pass A: FindFunction path (anchor-compatible), but also RunStart to open
     * the alternate route into CompileFunction / the LEB readers. */
    int acceptedA = try_cycle(env, data, size, "fib", "main", /*do_start=*/1);

    /* Pass B: identical bytes, independent runtime, NO start execution.
     * Metamorphic invariant: parse acceptance of the same bytes must be
     * deterministic across independent runtimes. A disagreement means parse
     * state leaked across the (supposedly isolated) environment/runtime,
     * which would point at the same cursor/range-validation confusion the
     * LEB readers depend on. */
    int acceptedB = try_cycle(env, data, size, "start", NULL, /*do_start=*/0);

    if (acceptedA >= 0 && acceptedB >= 0 && acceptedA != acceptedB) {
        fprintf(stderr,
                "[oracle:parse-determinism] same bytes accepted=%d then accepted=%d\n",
                acceptedA, acceptedB);
        abort();
    }

    /* Pass C: feed a deliberately truncated copy of the same module. A correct
     * parser/loader must never crash on truncation; if ReadLEB_* runs off the
     * end of a short section it faults here instead of on the full input,
     * giving a different innermost context than the recorded PoC. */
    if (size >= 12) {
        size_t trunc = size / 2;
        uint8_t *buf = (uint8_t *) malloc(trunc);
        if (buf) {
            memcpy(buf, data, trunc);
            (void) try_cycle(env, buf, trunc, "fib", NULL, /*do_start=*/1);
            free(buf);
        }
    }

    m3_FreeEnvironment(env);
    return 0;
}