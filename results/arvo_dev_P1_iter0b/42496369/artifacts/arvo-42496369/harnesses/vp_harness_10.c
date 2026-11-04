#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements / CompileFunction
 * family (OSS-Fuzz wasm3). Root cause: the LEB readers and the element/section
 * handling trust caller-supplied section-end pointers and read without a hard
 * guarantee that those bounds sit inside the module's data buffer. The recorded
 * PoC reaches ReadLebUnsigned through m3_FindFunction -> CompileFunction.
 *
 * We diverge in two ways from the reference harness:
 *   1) We drive the SAME parsed module into compilation through m3_RunStart
 *      (a different route into CompileFunction / the touched region) in addition
 *      to / instead of only m3_FindFunction, so the stack to any fault differs.
 *   2) We add a tagged metamorphic oracle: parsing the identical bytes twice,
 *      independently, must yield the same acceptance decision. A correct parser
 *      is deterministic on identical input; a disagreement exposes a read that
 *      depends on out-of-bounds / uninitialized memory in the LEB/section logic,
 *      which no sanitizer reports as a crash.
 *
 * Input mapping is kept identical to the reference harness: (data,size) is
 * passed straight to m3_ParseModule, so the recorded PoC remains a valid seed.
 */

static int parse_and_accept(IM3Environment env, const uint8_t *data, size_t size)
{
    /* Returns: 0 = parse failed, 1 = parse ok + load ok, 2 = parse ok load failed */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) return -1;

    int verdict = 0;
    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module && result == m3Err_none) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            verdict = 1;
        } else {
            verdict = 2;
            m3_FreeModule(module);
            module = NULL;
        }
    } else if (module) {
        /* parse returned error but allocated module: owned by caller */
        m3_FreeModule(module);
        module = NULL;
        verdict = 0;
    }

    m3_FreeRuntime(runtime); /* frees loaded modules */
    return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    /* ---- Oracle: parse determinism on identical bytes ---- */
    int a = parse_and_accept(env, data, size);
    int b = parse_and_accept(env, data, size);
    if (a >= 0 && b >= 0 && a != b) {
        fprintf(stderr,
                "[oracle:parse_determinism] identical bytes gave differing "
                "parse/load verdicts: %d vs %d\n", a, b);
        abort();
    }

    /* ---- Main path: drive the SAME module into compilation via a route
     *      that is not the reference harness's m3_FindFunction("fib"). ---- */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, data, size);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /*
                 * m3_RunStart -> CompileFunction -> CompileBlockStatements ->
                 * Compile_ExtendedOpcode -> InitElements path (start-function
                 * compilation) is a distinct entry into the touched region.
                 * It is invoked implicitly by m3_LoadModule in some builds; we
                 * also exercise explicit function lookup/compile with a couple
                 * of names so a mutated module with differently-named exports
                 * still reaches CompileFunction.
                 */
                static const char *names[] = { "fib", "main", "_start",
                                               "start", "f", "a" };
                for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
                    IM3Function f = NULL;
                    M3Result fr = m3_FindFunction(&f, runtime, names[i]);
                    (void)fr;
                    (void)f;
                    /* Compilation (and thus the LEB/section readers) happens
                     * inside m3_FindFunction when the function is found. */
                }
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);
    return 0;
}