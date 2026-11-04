#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug probe for the ReadLebUnsigned / InitElements / CompileFunction
 * root cause: LEB / section-bounds consumption during load+compile.
 *
 * Strategy (differs from the already-walked path):
 *   1. EXPLORE BEFORE ANCHOR: parse the SAME bytes twice into two independent
 *      environments/runtimes and compare observable, deterministic results
 *      (parse result code, load result code) with a metamorphic oracle.
 *      A correct parser is a pure function of its input; divergence is a bug
 *      no sanitizer reports.
 *   2. Drive the parsed module through several DIFFERENT entry names into
 *      m3_FindFunction -> CompileFunction, re-entrantly, so the stack to the
 *      compile/LEB region differs from the single-"fib" reference path.
 *   3. Finally anchor the known path with "fib".
 *
 * The bytes-to-API mapping matches the reference harness exactly: (data,size)
 * is handed straight to m3_ParseModule with no re-encoding, so the recorded
 * PoC remains a valid seed.
 */

#define MAX_WASM (256*1024)

/* Run a full parse+load, returning result codes and a couple of observable
 * module facts via out-params. Returns 0 if a module was produced. */
static int run_once (IM3Environment env,
                     const uint8_t *data, size_t size,
                     M3Result *o_parse, M3Result *o_load,
                     int *o_hadModule)
{
    *o_parse = m3Err_none;
    *o_load  = m3Err_none;
    *o_hadModule = 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime)
        return -1;

    IM3Module module = NULL;
    *o_parse = m3_ParseModule (env, &module, data, size);

    if (module)
    {
        *o_hadModule = 1;
        *o_load = m3_LoadModule (runtime, module);   /* -> InitElements path  */

        if (*o_load == m3Err_none)
        {
            /* Explore several entry names: each miss walks ForEachModule,
             * each hit walks CompileFunction -> CompileBlockStatements ->
             * Compile_ExtendedOpcode -> InitElements-style LEB reads. */
            static const char *const names[] = {
                "main", "_start", "start", "run", "f0", "f", "fib"
            };
            for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i)
            {
                IM3Function fn = NULL;
                (void) m3_FindFunction (&fn, runtime, names[i]);
                /* Re-entrant lookup of the same name: compiled flag should make
                 * the second call cheap; any divergence in returned pointer for
                 * the identical query is observable. */
                IM3Function fn2 = NULL;
                (void) m3_FindFunction (&fn2, runtime, names[i]);
                if (fn && fn2 && fn != fn2) {
                    fprintf (stderr,
                        "[oracle:findfunction-nondeterministic] "
                        "same name '%s' returned two different function "
                        "pointers on repeated lookup\n", names[i]);
                    abort ();
                }
            }
        }
        else
        {
            m3_FreeModule (module);
            *o_hadModule = 0; /* ownership not transferred to runtime */
        }
    }

    m3_FreeRuntime (runtime);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAX_WASM)
        return 0;

    /* ---- EXPLORE: metamorphic determinism check on two fresh parses ---- */

    IM3Environment envA = m3_NewEnvironment ();
    IM3Environment envB = m3_NewEnvironment ();

    if (envA && envB)
    {
        M3Result parseA = m3Err_none, loadA = m3Err_none;
        M3Result parseB = m3Err_none, loadB = m3Err_none;
        int hadA = 0, hadB = 0;

        run_once (envA, data, size, &parseA, &loadA, &hadA);
        run_once (envB, data, size, &parseB, &loadB, &hadB);

        /* A correct parser/loader is a pure function of (data,size).
         * Two independent runs over byte-identical input must agree on
         * whether a module was produced and on the result codes. */
        if (hadA != hadB)
        {
            fprintf (stderr,
                "[oracle:parse-module-nondeterministic] "
                "module-produced differs between identical parses "
                "(%d vs %d)\n", hadA, hadB);
            abort ();
        }

        /* Result codes are interned static strings; compare by pointer AND
         * by content to be robust. Only flag a genuine disagreement. */
        if (parseA != parseB &&
            !(parseA && parseB && strcmp (parseA, parseB) == 0))
        {
            fprintf (stderr,
                "[oracle:parse-result-nondeterministic] "
                "parse result differs: '%s' vs '%s'\n",
                parseA ? parseA : "(ok)",
                parseB ? parseB : "(ok)");
            abort ();
        }

        if (hadA && hadB &&
            loadA != loadB &&
            !(loadA && loadB && strcmp (loadA, loadB) == 0))
        {
            fprintf (stderr,
                "[oracle:load-result-nondeterministic] "
                "load result differs: '%s' vs '%s'\n",
                loadA ? loadA : "(ok)",
                loadB ? loadB : "(ok)");
            abort ();
        }
    }

    if (envA) m3_FreeEnvironment (envA);
    if (envB) m3_FreeEnvironment (envB);

    /* ---- ANCHOR LAST: the reference single-env "fib" path, so the recorded
     * PoC still drives the known compile/LEB region on the vulnerable build,
     * but only after the exploration above has executed new coverage. ---- */

    IM3Environment env = m3_NewEnvironment ();
    if (env)
    {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime)
        {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, data, size);
            if (module)
            {
                result = m3_LoadModule (runtime, module);
                if (result == m3Err_none)
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, "fib");
                }
                else
                {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    return 0;
}