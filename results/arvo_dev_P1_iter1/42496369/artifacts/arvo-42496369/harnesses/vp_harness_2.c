#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe: ReadLebUnsigned / ReadLEB_u32 walking a cursor that is
 * reached lazily from m3_FindFunction -> CompileFunction -> ... (ExtendedOpcode,
 * InitElements, etc.).
 *
 * Ordering: explore first, anchor last.
 *   1) Explore on a separate environment/runtime. Parse the SAME bytes, load,
 *      then look up several export names, including one carved from the input
 *      tail. Each lookup lazily compiles a function along a different route,
 *      and may run the start function.
 *   2) Anchor: the reference harness flow (stack 128, m3_FindFunction "fib").
 *
 * Oracles (only on library-accepted inputs):
 *   - Parsing identical bytes twice must agree on success or failure.
 *   - A successful lookup repeated must yield the same function.
 */

static void derive_name(const uint8_t *data, size_t size, char *out, size_t cap)
{
    /* The last byte gives a length; the name is taken from the bytes before it.
       This only reads the input; the module bytes passed to the API are unchanged. */
    out[0] = 0;
    if (size < 2 || cap < 2) return;
    size_t len = data[size - 1] % 16;
    if (len > size - 1) len = size - 1;
    if (len >= cap) len = cap - 1;
    const uint8_t *src = data + (size - 1 - len);
    for (size_t i = 0; i < len; ++i) {
        char c = (char) src[i];
        out[i] = c ? c : '_';
    }
    out[len] = 0;
}

static void explore(const uint8_t *data, size_t size)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 64 * 1024, NULL);
    if (!runtime) { m3_FreeEnvironment (env); return; }

    /* Oracle: parsing must be deterministic for identical bytes. */
    IM3Module m1 = NULL, m2 = NULL;
    M3Result r1 = m3_ParseModule (env, &m1, data, size);
    M3Result r2 = m3_ParseModule (env, &m2, data, size);
    if ((r1 == m3Err_none) != (r2 == m3Err_none) || ((m1 != NULL) != (m2 != NULL))) {
        fprintf (stderr, "[oracle:parse-determinism] parse of identical bytes disagreed (%s vs %s)\n",
                 r1 ? r1 : "ok", r2 ? r2 : "ok");
        abort ();
    }
    if (m2) m3_FreeModule (m2);

    if (m1) {
        M3Result lr = m3_LoadModule (runtime, m1);
        if (lr == m3Err_none) {
            char fuzzName [32];
            derive_name (data, size, fuzzName, sizeof (fuzzName));

            const char *names[] = { "_start", "main", "start", "run", "memory", "", fuzzName, "fib" };
            for (size_t i = 0; i < sizeof (names) / sizeof (names[0]); ++i) {
                IM3Function f1 = NULL, f2 = NULL;
                M3Result a = m3_FindFunction (&f1, runtime, names[i]);
                if (a == m3Err_none && f1) {
                    /* Oracle: a repeated successful lookup must return the same function. */
                    M3Result b = m3_FindFunction (&f2, runtime, names[i]);
                    if (b == m3Err_none && f2 != f1) {
                        fprintf (stderr, "[oracle:find-idempotence] '%s' resolved to %p then %p\n",
                                 names[i], (void *) f1, (void *) f2);
                        abort ();
                    }
                }
            }
        } else {
            m3_FreeModule (m1);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* 1) Explore before anchoring. */
    explore (data, size);

    /* 2) Anchor: same mapping as the reference harness. */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                    if (result == m3Err_none && f) {
                        /* Re-entrant lookup on the anchored path. */
                        IM3Function g = NULL;
                        M3Result r2 = m3_FindFunction (&g, runtime, "fib");
                        if (r2 == m3Err_none && g != f) {
                            fprintf (stderr, "[oracle:anchor-find-idempotence] fib resolved to %p then %p\n",
                                     (void *) f, (void *) g);
                            abort ();
                        }
                    }
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    (void) result;
    return 0;
}