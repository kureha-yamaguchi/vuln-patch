#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements root cause.
 *
 * Root cause (from the crash report): the LEB readers in m3_core.c walk a byte
 * pointer forward and the callers (notably InitElements in m3_env.c) consume
 * multiple LEB values from a section buffer without re-validating that the
 * running pointer stays inside the section bounds after each read. A crafted
 * element / data section lets the parsed state drive ReadLEB_u32 past the end.
 *
 * The already-known crash was reached through:
 *     m3_FindFunction -> CompileFunction -> ... -> AcquireCodePageWithCapacity
 * which is the *compile* path. To add new evidence we deliberately avoid the
 * compile path as the primary driver and instead push the SAME input-shape
 * through the LOAD path:
 *     m3_LoadModule -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned
 * so the stack to any fault differs.
 *
 * We also add a tagged determinism oracle: parsing the identical bytes twice
 * must yield the same accept/reject decision. A parser whose success depends on
 * out-of-bounds / uninitialized reads (the exact failure mode of the LEB
 * overrun) can report different results across runs of identical input; that is
 * a bug no sanitizer flags directly.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Keep the reference harness's bytes->API mapping: pass (data,size) raw. */

    /* ---- Pass 1: parse-only, record the decision. ---------------------- */
    int parse1_ok = 0;
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule (env, &module, data, size);
            parse1_ok = (r == m3Err_none) ? 1 : 0;
            if (module) {
                /* ParseModule owns a copy; a module not handed to a runtime
                 * must be freed here. */
                m3_FreeModule (module);
            }
            m3_FreeEnvironment (env);
        }
    }

    /* ---- Pass 2: parse again, same bytes, independent env. ------------- */
    int parse2_ok = 0;
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule (env, &module, data, size);
            parse2_ok = (r == m3Err_none) ? 1 : 0;
            if (module) {
                m3_FreeModule (module);
            }
            m3_FreeEnvironment (env);
        }
    }

    /* Oracle: identical input must produce an identical parse decision. */
    if (parse1_ok != parse2_ok) {
        fprintf (stderr,
                 "[oracle:parse-determinism] m3_ParseModule disagreed on "
                 "identical input: pass1=%d pass2=%d size=%zu\n",
                 parse1_ok, parse2_ok, size);
        abort ();
    }

    /* ---- Main drive: LOAD path, which runs InitElements. --------------- *
     * This is the distinct entry into the ReadLebUnsigned region: the
     * element-section LEB reads happen inside m3_LoadModule, not inside the
     * compile path the earlier harness used.                               */
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result r = m3_ParseModule (env, &module, data, size);
                if (module && r == m3Err_none) {
                    /* m3_LoadModule -> InitElements -> ReadLEB_u32 ...     */
                    M3Result lr = m3_LoadModule (runtime, module);
                    if (lr == m3Err_none) {
                        /* Loaded successfully: now exercise the start
                         * function path (m3_RunStart -> CompileFunction),
                         * another distinct route into the compile region
                         * that does not depend on a specific export name. */
                        /* Also try a couple of lookups to drive compilation
                         * of named functions if present. */
                        IM3Function f = NULL;
                        (void) m3_FindFunction (&f, runtime, "main");
                        f = NULL;
                        (void) m3_FindFunction (&f, runtime, "_start");
                        f = NULL;
                        (void) m3_FindFunction (&f, runtime, "fib");
                    } else {
                        /* LoadModule took ownership only on success in this
                         * API; on failure we must free the module. */
                        m3_FreeModule (module);
                    }
                } else if (module) {
                    m3_FreeModule (module);
                }
                m3_FreeRuntime (runtime);
            }
            m3_FreeEnvironment (env);
        }
    }

    return 0;
}