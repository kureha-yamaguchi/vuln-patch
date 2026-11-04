#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the ReadLebUnsigned / InitElements family.
 *
 * The original crash is a SEGV in ReadLebUnsigned, reached via
 *   m3_FindFunction -> CompileFunction -> ... -> Compile_ExtendedOpcode
 *                   -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
 * because a section's byte cursor is advanced across multiple LEB reads
 * while the (start..end) range handed to ReadLebUnsigned no longer
 * describes memory the module actually owns.
 *
 * InitElements also runs from m3_LoadModule directly, which gives a
 * DIFFERENT stack into the same crash frame than the already-walked
 * m3_FindFunction path (which stack-overflowed in AcquireCodePageWithCapacity).
 *
 * We:
 *   1) EXPLORE first: parse+load the module on runtime A (reaches InitElements
 *      via m3_LoadModule -- a distinct entry path).
 *   2) ANCHOR: parse again and drive m3_FindFunction on runtime B.
 *   3) ORACLE: a metamorphic determinism check. Any correct parser must
 *      return the same result for the same immutable bytes parsed into two
 *      independent environments. A disagreement means parser state depended
 *      on memory outside the module buffer -- the same root cause that makes
 *      ReadLebUnsigned read out of bounds.
 */

static M3Result parse_load_once(const uint8_t *buf, size_t size, int do_load)
{
    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return m3Err_mallocFailed;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return m3Err_mallocFailed;
    }

    IM3Module module = NULL;
    result = m3_ParseModule(env, &module, buf, (uint32_t)size);

    if (module) {
        if (do_load) {
            M3Result lr = m3_LoadModule(runtime, module);   /* -> InitElements */
            if (lr != m3Err_none) {
                /* ownership not transferred on failure */
                m3_FreeModule(module);
            }
            result = lr;
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Make two private, immutable copies so each run sees identical bytes
       and nothing the library does to one copy can leak into the other. */
    uint8_t *copyA = (uint8_t *)malloc(size);
    uint8_t *copyB = (uint8_t *)malloc(size);
    if (!copyA || !copyB) {
        free(copyA);
        free(copyB);
        return 0;
    }
    memcpy(copyA, data, size);
    memcpy(copyB, data, size);

    /* ---- EXPLORE: m3_LoadModule path into InitElements (distinct stack) ---- */
    M3Result loadA = parse_load_once(copyA, size, /*do_load=*/1);

    /* ---- Metamorphic twin: identical bytes, independent env/runtime ---- */
    M3Result loadB = parse_load_once(copyB, size, /*do_load=*/1);

    /* Oracle: deterministic parse+load. Same immutable input must yield the
       same pass/fail. Only compare the boolean outcome (success vs failure),
       since distinct M3Result string pointers for the same literal are equal
       but we stay conservative. */
    int okA = (loadA == m3Err_none);
    int okB = (loadB == m3Err_none);
    if (okA != okB) {
        fprintf(stderr,
                "[oracle:elem_section_nondeterminism] "
                "load A ok=%d (\"%s\") vs load B ok=%d (\"%s\") for identical bytes\n",
                okA, loadA ? loadA : "none",
                okB, loadB ? loadB : "none");
        abort();
    }

    /* ---- ANCHOR: drive the PoC through the original compile path too, so the
       recorded seed still exercises CompileFunction/ReadLebUnsigned. This runs
       on a fresh buffer/runtime; on the fixed build it returns cleanly. ---- */
    {
        uint8_t *copyC = (uint8_t *)malloc(size);
        if (copyC) {
            memcpy(copyC, data, size);

            IM3Environment env = m3_NewEnvironment();
            if (env) {
                IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
                if (runtime) {
                    IM3Module module = NULL;
                    M3Result r = m3_ParseModule(env, &module, copyC, (uint32_t)size);
                    if (module) {
                        r = m3_LoadModule(runtime, module);
                        if (r == m3Err_none) {
                            IM3Function f = NULL;
                            /* reaches CompileFunction -> CompileBlockStatements
                               -> Compile_ExtendedOpcode -> InitElements path */
                            (void)m3_FindFunction(&f, runtime, "fib");

                            /* Oracle: whatever m3_FindFunction reports, the
                               out-pointer contract must hold: success => f set,
                               failure => f NULL. A violation means the error
                               path escaped mid-compile without clearing state. */
                            IM3Function f2 = NULL;
                            M3Result r2 = m3_FindFunction(&f2, runtime, "fib");
                            if ((r2 == m3Err_none) != (f2 != NULL)) {
                                fprintf(stderr,
                                        "[oracle:find_function_outptr] "
                                        "result=\"%s\" but f=%p (contract violated)\n",
                                        r2 ? r2 : "none", (void *)f2);
                                abort();
                            }
                        } else {
                            m3_FreeModule(module);
                        }
                    }
                    m3_FreeRuntime(runtime);
                }
                m3_FreeEnvironment(env);
            }
            free(copyC);
        }
    }

    free(copyA);
    free(copyB);
    return 0;
}