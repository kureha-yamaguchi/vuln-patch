//
// Variant-analysis harness for the ReadLebUnsigned / InitElements root cause
// (wasm3 OSS-Fuzz). Same input shape as the reference fuzzer, but driven
// through a DIFFERENT entry sequence and with a metamorphic/consistency oracle
// that fires where no sanitizer does.
//
// ROOT CAUSE under study: during module load/compile, the readers
// (ReadLEB_u32 -> ReadLebUnsigned) and the element-section walker
// (InitElements) advance a `bytes_t` cursor and trust that cursor against the
// section end. The reported SEGV is a cursor/length assumption violation
// reachable through m3_LoadModule -> InitElements and through
// m3_FindFunction -> CompileFunction -> ... -> Compile_ExtendedOpcode.
//
// This harness anchors on the PoC (passes (data,size) straight to
// m3_ParseModule like the reference target) and then EXPLORES a different
// call ordering and a determinism oracle:
//
//   (A) Parse the same bytes TWICE into two independent environments/runtimes.
//       Load + FindFunction on both. A correct parser/compiler is a pure
//       function of the input bytes: both passes must agree on whether a
//       module parsed, whether it loaded, and whether the named function was
//       found/compiled. A divergence means state leaked across the (supposedly
//       isolated) environment boundary or an uninitialised value influenced the
//       cursor/length logic in the touched region -> [oracle:parse-determinism]
//       / [oracle:load-determinism] / [oracle:find-determinism].
//
//   (B) After a successful parse, LOAD first (drives InitElements), then try
//       a batch of different function-name lookups (drives CompileFunction ->
//       CompileBlockStatements -> Compile_ExtendedOpcode along several entry
//       points). This changes the stack that reaches ReadLebUnsigned relative
//       to the already-walked RemoveCodePageOfCapacity path.
//
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* classify the outcome of one full parse+load+find pass without depending on
 * the exact result string contents (only on success/failure categories). */
typedef struct {
    int parsed;      /* module object produced */
    int loaded;      /* m3_LoadModule returned success */
    int found;       /* a named function was found+compiled */
} pass_t;

static void run_pass (const uint8_t *data, size_t size,
                      const char *name, pass_t *out)
{
    out->parsed = 0;
    out->loaded = 0;
    out->found  = 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        out->parsed = 1;

        result = m3_LoadModule (runtime, module);   /* -> InitElements path */
        if (result == m3Err_none) {
            out->loaded = 1;

            IM3Function f = NULL;
            /* -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
               -> Compile_ExtendedOpcode -> InitElements-style LEB readers */
            result = m3_FindFunction (&f, runtime, name);
            if (result == m3Err_none && f)
                out->found = 1;
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping: (data,size) go
     * straight to m3_ParseModule, so the recorded PoC remains a valid seed. */
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* A pool of candidate function names. "fib" matches the reference target
     * and keeps the PoC on its original lookup; the others open additional
     * entry paths into CompileFunction for mutated inputs. */
    static const char *const names[] = {
        "fib", "main", "_start", "start", "f", "a", "test"
    };
    const size_t n_names = sizeof(names) / sizeof(names[0]);

    /* Pick the primary name from an input byte so mutations explore different
     * compile entry points, but anchor the very first byte-0 case on "fib". */
    size_t pick = (size_t)data[0] % n_names;

    /* ---- Pass 1 and Pass 2: identical inputs, independent environments ---- */
    pass_t p1, p2;
    run_pass (data, size, names[pick], &p1);
    run_pass (data, size, names[pick], &p2);

    /* [oracle] Parsing/loading/compiling a fixed byte buffer must be
     * deterministic across two freshly-created, isolated environments.
     * Any disagreement implies cross-environment state leakage or an
     * uninitialised-value dependence in the touched reader/compiler region. */
    if (p1.parsed != p2.parsed) {
        fprintf(stderr, "[oracle:parse-determinism] parse differs across "
                        "independent envs: %d vs %d\n", p1.parsed, p2.parsed);
        abort();
    }
    if (p1.parsed && p2.parsed) {
        if (p1.loaded != p2.loaded) {
            fprintf(stderr, "[oracle:load-determinism] load differs across "
                            "independent envs: %d vs %d\n",
                            p1.loaded, p2.loaded);
            abort();
        }
        if (p1.loaded && p2.loaded && p1.found != p2.found) {
            fprintf(stderr, "[oracle:find-determinism] find/compile differs "
                            "across independent envs for name '%s': %d vs %d\n",
                            names[pick], p1.found, p2.found);
            abort();
        }
    }

    /* ---- Explore: one more load, then sweep several lookup names ----
     * This drives CompileFunction/Compile_ExtendedOpcode via distinct
     * function names (different entry orderings into the touched region)
     * than the single "fib" lookup the reference harness performs. */
    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    if (m3_ParseModule (env, &module, data, size) == m3Err_none && module) {
        if (m3_LoadModule (runtime, module) == m3Err_none) {
            /* Sweep every candidate name against the SAME loaded module.
             * Compiling one function must not corrupt the ability to resolve
             * another; re-entrant FindFunction calls exercise the compiler's
             * reuse of the shared compilation / code-page state. */
            for (size_t i = 0; i < n_names; ++i) {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, names[i]);
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}