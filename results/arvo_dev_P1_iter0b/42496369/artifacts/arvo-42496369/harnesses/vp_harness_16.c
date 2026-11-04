#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Sibling-bug harness for the ReadLebUnsigned / InitElements / CompileFunction
 * region. We keep the PoC byte mapping (raw (data,size) -> m3_ParseModule),
 * but diverge from the reference harness in two ways:
 *
 *   1) We drive the SAME parsed module through a *different call sequence*:
 *      multiple m3_FindFunction lookups with distinct names, plus an explicit
 *      m3_RunStart, which re-enters CompileFunction -> CompileBlockStatements
 *      and (via element section init in load) the ReadLEB_u32 path, exercising
 *      re-entrant / repeated use of the compilation code pages. This changes
 *      the stack that reaches the faulting region.
 *
 *   2) We add a tagged [oracle:...] invariant check that no sanitizer performs:
 *      the result string returned by the API must be a readable C string, and
 *      finding a function must be consistent (a NULL function must coincide
 *      with a non-NULL result string). A correct implementation never returns
 *      result==0 with f==NULL from m3_FindFunction, and never the reverse.
 */

#define MIN_SIZE 8
#define MAX_SIZE (256 * 1024)

/* A few candidate names to vary the lookup path. The PoC names "fib"/"na"
 * fragments; using several distinct names forces ForEachModule/v_FindFunction
 * and, on a hit, CompileFunction along different control flow. */
static const char *g_names[] = {
    "fib", "na", "main", "start", "_start", "f", "run", "table", "elem"
};

static int looks_like_cstr(const char *s) {
    /* bounded readability probe: a valid M3Result is a static C string. */
    if (!s) return 1;
    for (size_t i = 0; i < 4096; ++i) {
        if (s[i] == '\0') return 1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < MIN_SIZE || size > MAX_SIZE) {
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
    /* Same bytes-to-API mapping as the reference harness: raw buffer, no prefix. */
    M3Result pres = m3_ParseModule(env, &module, data, size);

    if (!looks_like_cstr(pres)) {
        fprintf(stderr, "[oracle:result-not-cstr] m3_ParseModule returned non-string result\n");
        abort();
    }

    if (module) {
        M3Result lres = m3_LoadModule(runtime, module);

        if (!looks_like_cstr(lres)) {
            fprintf(stderr, "[oracle:result-not-cstr] m3_LoadModule returned non-string result\n");
            abort();
        }

        if (lres == m3Err_none) {
            /* module ownership transferred to runtime on success */

            /* Diverging call sequence: iterate several lookups. On a successful
             * find, CompileFunction runs; element-section init already ran in
             * load. Repeated lookups re-enter the compile region. */
            size_t n = sizeof(g_names) / sizeof(g_names[0]);

            /* Pick a rotation offset from the input so mutations vary order. */
            size_t off = (size_t)data[0] % n;

            for (size_t k = 0; k < n; ++k) {
                size_t idx = (off + k) % n;
                IM3Function f = NULL;
                M3Result fres = m3_FindFunction(&f, runtime, g_names[idx]);

                if (!looks_like_cstr(fres)) {
                    fprintf(stderr, "[oracle:result-not-cstr] m3_FindFunction returned non-string result\n");
                    abort();
                }

                /* Oracle: a correct m3_FindFunction never reports success
                 * (result==0) while handing back a NULL function, nor failure
                 * (result!=0) with a non-NULL function. The _catch in
                 * m3_FindFunction nulls the function on error, so the paired
                 * relation must hold for any correct implementation. */
                if (fres == m3Err_none && f == NULL) {
                    fprintf(stderr,
                        "[oracle:find-success-null] m3_FindFunction '%s' returned success but NULL function\n",
                        g_names[idx]);
                    abort();
                }
                if (fres != m3Err_none && f != NULL) {
                    fprintf(stderr,
                        "[oracle:find-fail-nonnull] m3_FindFunction '%s' returned error but non-NULL function\n",
                        g_names[idx]);
                    abort();
                }

                /* If a function was found and compiled, re-finding it must be
                 * idempotent w.r.t. the pointer: a second lookup of the same
                 * name must return the same function object (already compiled,
                 * so CompileFunction is skipped). This catches state corruption
                 * in the compile region that a single lookup would hide. */
                if (f != NULL) {
                    IM3Function f2 = NULL;
                    M3Result fres2 = m3_FindFunction(&f2, runtime, g_names[idx]);
                    if (!looks_like_cstr(fres2)) {
                        fprintf(stderr, "[oracle:result-not-cstr] second m3_FindFunction returned non-string result\n");
                        abort();
                    }
                    if (fres2 == m3Err_none && f2 != f) {
                        fprintf(stderr,
                            "[oracle:find-nonidempotent] repeated m3_FindFunction '%s' returned different function pointer\n",
                            g_names[idx]);
                        abort();
                    }
                }
            }

            /* Additional entry into the region: explicitly run start function.
             * This re-enters CompileFunction via m3_RunStart for the start
             * function, a path the reference harness never takes. */
            M3Result sres = m3_RunStart(module);
            (void)sres;

        } else {
            /* load failed: we still own the module */
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}