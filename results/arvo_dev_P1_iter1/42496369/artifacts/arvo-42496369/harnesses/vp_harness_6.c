//
// Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
// Routes the SAME module bytes through LoadModule (-> InitElements -> ReadLEB_u32)
// and through repeated/re-entrant FindFunction + RunStart compilation paths,
// then adds determinism/consistency oracles no sanitizer checks.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// Try to parse+load a fresh module from the given bytes in a fresh runtime.
// Returns 1 if LoadModule succeeded (module owned by runtime), else 0.
// out_found receives whether the named function was located & compiled OK.
static int build_and_probe (const uint8_t *data, size_t size,
                            const char *fname, int *out_load_ok, int *out_find_ok)
{
    *out_load_ok = 0;
    *out_find_ok = 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    int loaded = 0;
    if (module) {
        result = m3_LoadModule (runtime, module);        // -> InitElements -> ReadLEB_u32
        if (result == m3Err_none) {
            loaded = 1;
            *out_load_ok = 1;

            // EXPLORE: drive the start function path (m3_RunStart -> CompileFunction)
            // before the anchored FindFunction, so the fault stack (if any) differs.
            (void) m3_RunStart (module);

            IM3Function f = NULL;
            // ANCHOR: the original crash path.
            result = m3_FindFunction (&f, runtime, fname);
            if (result == m3Err_none && f) {
                *out_find_ok = 1;
                // Re-entrant: look the same function up again; a compiled function
                // must stay found and identical. Exercises the already-compiled path.
                IM3Function f2 = NULL;
                M3Result r2 = m3_FindFunction (&f2, runtime, fname);
                if (r2 == m3Err_none && f2 != f) {
                    fprintf (stderr,
                        "[oracle:findfunc-nondeterministic] same name resolved to different functions\n");
                    abort ();
                }
            }
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
    return loaded;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    // Derive a function-name probe from the tail of the input so mutations vary
    // the lookup target, while still defaulting toward the reference "fib".
    char fname[16];
    {
        size_t take = size < 6 ? size : 6;
        size_t j = 0;
        for (size_t i = size - take; i < size && j < sizeof(fname) - 1; ++i) {
            uint8_t c = data[i];
            // keep it a plausible identifier byte
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_')
                fname[j++] = (char) c;
        }
        fname[j] = 0;
        if (j == 0)
            strcpy (fname, "fib");
    }

    // First full run.
    int load1 = 0, find1 = 0;
    int loaded1 = build_and_probe (data, size, fname, &load1, &find1);
    (void) loaded1;

    // Metamorphic / determinism oracle: parsing+loading the SAME bytes a second
    // time, in a completely fresh environment+runtime, must reach the same verdict.
    // A divergence means the parse/load/compile path depends on uninitialized or
    // leftover state across the shared compilation buffer / element cursor --
    // exactly the kind of re-entrant cursor assumption the ReadLeb callers make.
    int load2 = 0, find2 = 0;
    build_and_probe (data, size, fname, &load2, &find2);

    if (load1 != load2) {
        fprintf (stderr,
            "[oracle:load-nondeterministic] m3_LoadModule verdict differed across identical runs (%d vs %d)\n",
            load1, load2);
        abort ();
    }

    if (load1 && load2 && find1 != find2) {
        fprintf (stderr,
            "[oracle:find-nondeterministic] m3_FindFunction verdict differed across identical runs (%d vs %d)\n",
            find1, find2);
        abort ();
    }

    return 0;
}