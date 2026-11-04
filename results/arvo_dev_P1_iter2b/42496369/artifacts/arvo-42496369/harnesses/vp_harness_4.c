#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * Root-cause target: ReadLebUnsigned / ReadLEB_u32 reading past a truncated
 * buffer. The recorded PoC crashes inside InitElements (called from
 * m3_LoadModule), where ReadLEB_u32 over the element section runs on
 * bytes that the parse phase did not fully bound.
 *
 * Anchor: keep the reference harness's exact byte->API mapping, feeding
 * (data,size) straight into m3_ParseModule then m3_LoadModule, so the PoC
 * reproduces through InitElements.
 *
 * Exploration (new route on the fixed build):
 *   - drive the parsed/loaded module through m3_RunStart (a route-in that
 *     itself reaches CompileFunction -> CompileBlockStatements), which no
 *     accepted harness calls;
 *   - attempt several distinct function-name lookups through m3_FindFunction
 *     so CompileFunction is exercised on multiple functions of the module,
 *     opening additional ReadLEB_u32 call sites (CompileLocals, etc.).
 */

static const char *g_names[] = {
    "fib", "main", "_start", "start", "f", "test", "run"
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime)
    {
        IM3Module module = NULL;

        /* Same byte->API mapping as the reference harness: raw (data,size). */
        result = m3_ParseModule (env, &module, data, size);

        if (module)
        {
            result = m3_LoadModule (runtime, module);

            if (result == 0)
            {
                /* New route: run the module's start function. This path goes
                 * m3_RunStart -> CompileFunction -> CompileBlockStatements,
                 * another way of reaching the ReadLEB_u32 region. */
                (void) m3_RunStart (module);

                /* Exercise CompileFunction over several candidate names so the
                 * ReadLEB_u32 call sites inside compilation (CompileLocals,
                 * Compile_ExtendedOpcode, etc.) are hit for whatever function
                 * the module actually exports. */
                for (size_t i = 0; i < sizeof(g_names)/sizeof(g_names[0]); ++i)
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, g_names[i]);
                }

                /* Also try a name carved from the fuzz input itself, so the
                 * mutator can steer lookups toward real export names. */
                {
                    size_t n = size;
                    if (n > 31) n = 31;
                    char namebuf[32];
                    memcpy (namebuf, data, n);
                    namebuf[n] = '\0';
                    /* trim to printable, NUL-safe already */
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, namebuf);
                }
            }
            else
            {
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);

    return 0;
}