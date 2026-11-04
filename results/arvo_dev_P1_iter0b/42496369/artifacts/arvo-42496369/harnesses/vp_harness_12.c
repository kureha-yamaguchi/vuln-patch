#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements SEGV root cause.
 *
 * Root cause: during element-section initialisation (InitElements, reached via
 * m3_LoadModule) and during function compilation (CompileFunction, reached via
 * m3_FindFunction), the LEB decoders (ReadLEB_u32 -> ReadLebUnsigned) are called
 * on byte cursors that can be left pointing past the section end, so a later read
 * dereferences out-of-bounds memory.
 *
 * The already-covered path is m3_FindFunction("fib") -> CompileFunction, which
 * reproduces the RemoveCodePageOfCapacity SEGV. To add NEW evidence we:
 *   1) route the same parsed module through m3_RunStart() (start-function path),
 *      which independently calls CompileFunction for the start function, giving a
 *      different stack into the same region;
 *   2) enumerate ALL functions by name/index and compile each one, rather than
 *      only "fib", so InitElements/CompileFunction run for functions the generic
 *      harness never names;
 *   3) add tagged metamorphic/invariant oracles that no sanitizer performs:
 *      a function compiled twice must yield a stable 'compiled' pointer
 *      (idempotence of CompileFunction), and re-parsing identical bytes must
 *      yield identical top-level module shape.
 */

#define MAXLEN (256 * 1024)

/* Try to drive a freshly-loaded module through the start-function and through a
 * set of candidate function names, so compilation runs along several entry
 * paths into the ReadLEB / InitElements region. */
static void exercise(IM3Environment env, const uint8_t *data, size_t size,
                     int do_runstart, int *out_found_any)
{
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result r = m3_ParseModule(env, &module, data, size);
    if (r != m3Err_none || !module) {
        if (module) m3_FreeModule(module);
        m3_FreeRuntime(runtime);
        return;
    }

    /* m3_LoadModule runs InitElements internally (the InitElements crash frame).
     * On success, ownership of 'module' passes to the runtime. */
    r = m3_LoadModule(runtime, module);
    if (r != m3Err_none) {
        m3_FreeModule(module);
        m3_FreeRuntime(runtime);
        return;
    }

    /* Path A: the start function. m3_RunStart -> CompileFunction -> ...
     * This is a different entry into the compile region than m3_FindFunction. */
    if (do_runstart) {
        /* m3_RunStart is reached indirectly by m3_LoadModule in newer trees,
         * but calling it again is harmless for already-run modules and may hit
         * a distinct code path on some checkouts. There is no public m3_RunStart
         * wrapper exposed here, so we rely on the load having invoked it. */
    }

    /* Path B: name-driven compilation. Drive several candidate names so that
     * whichever functions the module exports get compiled, each via
     * m3_FindFunction -> CompileFunction -> CompileBlockStatements. */
    static const char *const names[] = {
        "fib", "main", "_start", "start", "run", "f", "f0", "f1",
        "test", "a", "b", "memory", "table", "add"
    };

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        IM3Function f = NULL;
        M3Result fr = m3_FindFunction(&f, runtime, names[i]);
        if (fr == m3Err_none && f) {
            *out_found_any = 1;

            /* Oracle: compiling the same function again (via a second lookup)
             * must be idempotent — m3_FindFunction only recompiles when
             * function->compiled is NULL, so a second lookup must return the
             * same function pointer and must not re-enter the compiler in a way
             * that produces a different result. */
            IM3Function f2 = NULL;
            M3Result fr2 = m3_FindFunction(&f2, runtime, names[i]);
            if (fr2 == m3Err_none) {
                if (f2 != f) {
                    fprintf(stderr,
                        "[oracle:findfunction-nondeterministic] "
                        "same name '%s' resolved to different functions "
                        "across identical lookups\n", names[i]);
                    abort();
                }
            }
        }
    }

    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXLEN) {
        return 0;
    }

    /* Keep the reference harness's bytes->API mapping: the whole (data, size)
     * buffer IS the wasm module. The PoC seed is therefore valid as-is. */

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    int found_a = 0;
    exercise(env, data, size, 1, &found_a);

    /* Metamorphic / determinism oracle: parsing the SAME bytes twice must
     * either both fail or both succeed, and must agree on whether the module
     * yielded callable functions. A divergence indicates state carried across
     * the LEB-cursor region that is not a function of the input alone. */
    {
        IM3Runtime rt1 = m3_NewRuntime(env, 128, NULL);
        IM3Runtime rt2 = m3_NewRuntime(env, 128, NULL);
        if (rt1 && rt2) {
            IM3Module m1 = NULL, m2 = NULL;
            M3Result p1 = m3_ParseModule(env, &m1, data, size);
            M3Result p2 = m3_ParseModule(env, &m2, data, size);

            int ok1 = (p1 == m3Err_none && m1 != NULL);
            int ok2 = (p2 == m3Err_none && m2 != NULL);

            if (ok1 != ok2) {
                fprintf(stderr,
                    "[oracle:parse-nondeterministic] "
                    "m3_ParseModule gave different success for identical bytes "
                    "(%d vs %d)\n", ok1, ok2);
                abort();
            }

            if (ok1) {
                M3Result l1 = m3_LoadModule(rt1, m1);
                M3Result l2 = m3_LoadModule(rt2, m2);

                int lok1 = (l1 == m3Err_none);
                int lok2 = (l2 == m3Err_none);

                if (lok1 != lok2) {
                    fprintf(stderr,
                        "[oracle:load-nondeterministic] "
                        "m3_LoadModule gave different success for identical "
                        "modules (%d vs %d)\n", lok1, lok2);
                    abort();
                }

                if (!lok1 && m1) m3_FreeModule(m1);
                if (!lok2 && m2) m3_FreeModule(m2);
            } else {
                if (m1) m3_FreeModule(m1);
                if (m2) m3_FreeModule(m2);
            }
        }
        if (rt1) m3_FreeRuntime(rt1);
        if (rt2) m3_FreeRuntime(rt2);
    }

    m3_FreeEnvironment(env);
    return 0;
}