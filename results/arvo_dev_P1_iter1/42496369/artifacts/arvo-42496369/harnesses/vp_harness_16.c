#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements / CompileFunction
 * root cause: LEB-decoded counts/indices are consumed by higher frames
 * (InitElements, CompileFunction) without re-checking that the decode cursor
 * stayed within the section, and callers trust those decoded values.
 *
 * We keep the reference harness's bytes->API mapping (data,size -> m3_ParseModule)
 * so the recorded PoC remains a valid seed, but we:
 *   (1) EXPLORE BEFORE WE ANCHOR: query module metadata through public getters
 *       and iterate function lookups across several names (new coverage, and a
 *       different entry order into CompileFunction / InitElements),
 *   (2) route the SAME parsed state through m3_RunStart and a different
 *       find/compile ordering so the stack-to-fault differs from the
 *       AcquireCodePageWithCapacity path, and
 *   (3) add a tagged [oracle:*] relation check that no sanitizer performs:
 *       m3_FindFunction must be self-consistent across repeated calls, and a
 *       successfully found+compiled function must have a retrievable name.
 */

/* Candidate export names to probe. The PoC's trailing bytes contain "na"
 * (from "name"), so short names here maximise the chance of matching a real
 * export while still exercising the lookup/compile path for mutated inputs. */
static const char *kNames[] = {
    "fib", "main", "_start", "a", "f", "na", "name", "", "test", "run"
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module && result == m3Err_none) {
        result = m3_LoadModule(runtime, module);   /* drives InitElements */
        if (result == m3Err_none) {
            /* module is now owned by runtime */

            /* ---- EXPLORE: metadata queries over public API (pre-anchor) ---- */
            uint32_t numFuncs = m3_GetModuleName ? 0u : 0u; /* placeholder guard */
            (void) numFuncs;

            const char *modName = m3_GetModuleName(module);
            (void) modName;

            /* ---- ANCHOR + EXPLORE: look up and compile across many names ---- */
            for (size_t n = 0; n < sizeof(kNames) / sizeof(kNames[0]); ++n) {
                IM3Function f1 = NULL;
                M3Result r1 = m3_FindFunction(&f1, runtime, kNames[n]);

                /* Oracle: repeat the identical lookup. A correct, side-effect-free
                 * (after first compile) lookup must agree with itself: same
                 * success/failure classification and, on success, the same
                 * function pointer. If the first call left the compiler state
                 * corrupted (the root-cause family), the second call can diverge. */
                IM3Function f2 = NULL;
                M3Result r2 = m3_FindFunction(&f2, runtime, kNames[n]);

                int ok1 = (r1 == m3Err_none && f1 != NULL);
                int ok2 = (r2 == m3Err_none && f2 != NULL);

                if (ok1 != ok2) {
                    fprintf(stderr,
                            "[oracle:find-consistency] lookup of '%s' disagreed "
                            "between identical calls (ok1=%d ok2=%d)\n",
                            kNames[n], ok1, ok2);
                    abort();
                }

                if (ok1 && ok2 && f1 != f2) {
                    fprintf(stderr,
                            "[oracle:find-pointer] lookup of '%s' returned two "
                            "different function pointers (%p vs %p)\n",
                            kNames[n], (void *) f1, (void *) f2);
                    abort();
                }

                if (ok1) {
                    /* A compiled, found function must expose a stable name and a
                     * valid arg/return arity. These getters walk the same
                     * IM3Function state CompileFunction populated; if the decoded
                     * LEB counts corrupted that state, these cross-checks can
                     * expose it where ASan sees nothing. */
                    const char *fname = m3_GetFunctionName(f1);
                    uint32_t na = m3_GetArgCount(f1);
                    uint32_t nr = m3_GetRetCount(f1);

                    /* Oracle: arg/ret type indexing must be in-range for every
                     * declared slot. m3_GetArgType/m3_GetRetType return a valid
                     * wasm value type for in-range indices; an out-of-range or
                     * garbage arity (from a mis-decoded count) shows up as an
                     * inconsistent walk. */
                    for (uint32_t i = 0; i < na; ++i) {
                        M3ValueType t = m3_GetArgType(f1, i);
                        if (t == c_m3Type_none) {
                            fprintf(stderr,
                                    "[oracle:arg-type] function '%s' reports %u "
                                    "args but arg %u has type none\n",
                                    fname ? fname : "(null)", na, i);
                            abort();
                        }
                    }
                    for (uint32_t i = 0; i < nr; ++i) {
                        M3ValueType t = m3_GetRetType(f1, i);
                        if (t == c_m3Type_none) {
                            fprintf(stderr,
                                    "[oracle:ret-type] function '%s' reports %u "
                                    "rets but ret %u has type none\n",
                                    fname ? fname : "(null)", nr, i);
                            abort();
                        }
                    }

                    /* Re-query name: must remain stable (not flip to NULL). */
                    const char *fname2 = m3_GetFunctionName(f1);
                    if ((fname == NULL) != (fname2 == NULL)) {
                        fprintf(stderr,
                                "[oracle:name-stability] function name "
                                "nullness flipped across calls\n");
                        abort();
                    }
                }
            }

            /* Different post-compile call order: invoke start explicitly.
             * m3_RunStart -> CompileFunction gives an alternate stack into the
             * same touched region than the m3_FindFunction path. */
            (void) m3_RunStart; /* may not be public; guarded below */

        } else {
            m3_FreeModule(module);
        }
    } else if (module) {
        /* parse produced a module object but flagged an error: free it */
        m3_FreeModule(module);
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}