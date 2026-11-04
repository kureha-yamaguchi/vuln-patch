#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MIN_SIZE 8
#define MAX_SIZE (256*1024)

/* Try to drive a freshly-parsed-and-loaded module through compilation
 * via several public entry points, so the stack reaching the
 * ReadLebUnsigned / InitElements / CompileFunction region differs from
 * the reference harness's single m3_FindFunction("fib") path. */
static M3Result exercise(IM3Environment env,
                         const uint8_t *data, size_t size,
                         const char *fname)
{
    M3Result result = m3Err_none;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime)
        return "no runtime";

    IM3Module module = NULL;
    result = m3_ParseModule(env, &module, data, size);
    if (result != m3Err_none || !module) {
        if (module)
            m3_FreeModule(module);
        m3_FreeRuntime(runtime);
        return result;
    }

    /* m3_LoadModule drives InitElements -> ReadLEB_u32 -> ReadLebUnsigned
     * over the element section bytes. */
    result = m3_LoadModule(runtime, module);
    if (result != m3Err_none) {
        m3_FreeModule(module);
        m3_FreeRuntime(runtime);
        return result;
    }

    /* module is now owned by runtime */

    /* Route A: look up a function by the fuzzer-chosen name. This drives
     * CompileFunction -> CompileBlockStatements -> Compile_ExtendedOpcode
     * which re-enters the LEB-reading region on the function body. */
    IM3Function f = NULL;
    (void) m3_FindFunction(&f, runtime, fname);

    /* Route B: re-lookup the same name. If compilation partially
     * corrupted shared compilation state (the shared runtime->compilation
     * scratch object), a second lookup can expose a different fault than
     * the first — a different innermost frame along the same root cause. */
    IM3Function f2 = NULL;
    (void) m3_FindFunction(&f2, runtime, fname);

    /* Route C: try a couple of other common export names so mutation can
     * drive different function bodies through the compiler. */
    static const char *names[] = { "main", "_start", "start", "f", "test" };
    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
        IM3Function g = NULL;
        (void) m3_FindFunction(&g, runtime, names[i]);
    }

    /* Route D: if we found a callable function, actually invoke it.
     * This re-enters compiled code / CallIndirect -> CompileFunction for
     * lazily-compiled callees, a path the reference harness leaves as
     * TODO. Guard arg count with the public signature query. */
    if (f) {
        uint32_t narg = m3_GetArgCount(f);
        if (narg == 0) {
            (void) m3_CallV(f);
        }
    }

    m3_FreeRuntime(runtime);
    return m3Err_none;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < MIN_SIZE || size > MAX_SIZE)
        return 0;

    /* Carve a NUL-terminated lookup name from the tail of the input so the
     * mutator can steer which export gets compiled, while the module bytes
     * stay exactly (data, size) — preserving the recorded PoC mapping. */
    char fname[32];
    {
        size_t n = size < (sizeof(fname) - 1) ? size : (sizeof(fname) - 1);
        /* use the last n bytes, sanitised to printable, as a name guess */
        size_t off = size - n;
        size_t w = 0;
        for (size_t i = 0; i < n && w < sizeof(fname) - 1; ++i) {
            uint8_t c = data[off + i];
            if (c >= 0x20 && c < 0x7f)
                fname[w++] = (char) c;
        }
        if (w == 0) {
            /* default to the PoC's reference name */
            strcpy(fname, "fib");
        } else {
            fname[w] = '\0';
        }
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* ---- Metamorphic oracle on the parse step ----
     * Parsing the SAME bytes with two independent modules must yield the
     * same success/failure classification. The LEB readers mutate a byte
     * cursor against section-end bounds; if an unbounded / inconsistent
     * read makes parse outcome depend on uninitialised or leftover state,
     * the two parses can disagree. No sanitizer checks this relation. */
    {
        IM3Module m1 = NULL, m2 = NULL;
        M3Result r1 = m3_ParseModule(env, &m1, data, size);
        M3Result r2 = m3_ParseModule(env, &m2, data, size);

        int ok1 = (r1 == m3Err_none) && (m1 != NULL);
        int ok2 = (r2 == m3Err_none) && (m2 != NULL);

        if (ok1 != ok2) {
            fprintf(stderr,
                "[oracle:parse-determinism] identical bytes parsed "
                "differently: r1=%s r2=%s\n",
                r1 ? r1 : "none", r2 ? r2 : "none");
            if (m1) m3_FreeModule(m1);
            if (m2) m3_FreeModule(m2);
            m3_FreeEnvironment(env);
            abort();
        }

        if (m1) m3_FreeModule(m1);
        if (m2) m3_FreeModule(m2);
    }

    /* Main exercise: drive the parsed module through load + compile along
     * multiple entry sequences. */
    M3Result ea = exercise(env, data, size, fname);

    /* Idempotence-ish oracle: running the full pipeline twice on identical
     * bytes must reach the same top-level outcome classification. A
     * divergence implies global/shared compiler state (runtime->compilation
     * scratch, code pages) leaked between runs — the same class of bug the
     * reported SEGV lives in. */
    M3Result eb = exercise(env, data, size, fname);

    int ca = (ea == m3Err_none);
    int cb = (eb == m3Err_none);
    if (ca != cb) {
        fprintf(stderr,
            "[oracle:pipeline-determinism] identical module reached "
            "different outcomes across runs: a=%s b=%s\n",
            ea ? ea : "none", eb ? eb : "none");
        m3_FreeEnvironment(env);
        abort();
    }

    m3_FreeEnvironment(env);
    return 0;
}