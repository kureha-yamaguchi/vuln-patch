#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Parse the same bytes twice, independently, and confirm the public parser
 * is deterministic: a correct parser must accept-or-reject identically and
 * expose an identical module name for identical input. The LEB/InitElements
 * root cause can leave module state depending on uninitialised / out-of-bounds
 * reads; such nondeterminism (or divergent accept/reject) is observable here
 * even when no sanitizer fires. */

static int parse_once (IM3Environment env, const uint8_t *buf, size_t n,
                       int *o_accepted, char *o_name, size_t name_cap)
{
    IM3Module module = NULL;
    M3Result r = m3_ParseModule (env, &module, buf, n);

    *o_accepted = (r == m3Err_none && module != NULL);
    if (o_name && name_cap) o_name[0] = 0;

    if (module)
    {
        const char *mn = m3_GetModuleName (module);
        if (mn && o_name && name_cap)
        {
            strncpy (o_name, mn, name_cap - 1);
            o_name[name_cap - 1] = 0;
        }
        /* module not loaded into a runtime -> free it directly */
        m3_FreeModule (module);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    /* Make an owned copy of the module bytes so both parse passes and the
     * load pass see identical, independent buffers (m3_LoadModule takes
     * ownership of the bytes referenced by the module). */
    uint8_t *copyA = (uint8_t *) malloc (size);
    uint8_t *copyB = (uint8_t *) malloc (size);
    uint8_t *copyC = (uint8_t *) malloc (size);
    if (!copyA || !copyB || !copyC) { free(copyA); free(copyB); free(copyC); return 0; }
    memcpy (copyA, data, size);
    memcpy (copyB, data, size);
    memcpy (copyC, data, size);

    /* ---- ORACLE: parse determinism (runs before the anchored crash path) ---- */
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env)
        {
            int accA = 0, accB = 0;
            char nameA[128], nameB[128];
            parse_once (env, copyA, size, &accA, nameA, sizeof nameA);
            parse_once (env, copyB, size, &accB, nameB, sizeof nameB);

            if (accA != accB)
            {
                fprintf (stderr,
                    "[oracle:parse_determinism] same bytes accepted=%d then accepted=%d\n",
                    accA, accB);
                abort ();
            }
            if (accA && accB && strncmp (nameA, nameB, sizeof nameA) != 0)
            {
                fprintf (stderr,
                    "[oracle:parse_determinism] module name diverged: '%s' vs '%s'\n",
                    nameA, nameB);
                abort ();
            }
            m3_FreeEnvironment (env);
        }
    }
    free (copyA);
    free (copyB);

    /* ---- EXPLORE: drive the InitElements / RunStart region via m3_LoadModule,
     * a different stack into the touched code than the m3_FindFunction->Compile
     * path that the earlier harness used. m3_LoadModule triggers InitElements,
     * which is one of the named crash frames and reads element-section LEBs. ---- */
    {
        IM3Environment env = m3_NewEnvironment ();
        if (env)
        {
            IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
            if (runtime)
            {
                IM3Module module = NULL;
                M3Result r = m3_ParseModule (env, &module, copyC, size);
                if (module)
                {
                    /* m3_LoadModule -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned */
                    r = m3_LoadModule (runtime, module);
                    if (r == m3Err_none)
                    {
                        /* Reach RunStart path (start section) which can re-enter
                         * CompileFunction via a different caller than FindFunction. */
                        IM3Function f = NULL;

                        /* Try several lookup names so the compile path is driven
                         * with varied target functions; still anchors on the
                         * original m3_FindFunction -> CompileFunction chain. */
                        static const char *names[] = { "fib", "main", "_start", "start", "f" };
                        for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i)
                        {
                            f = NULL;
                            (void) m3_FindFunction (&f, runtime, names[i]);
                            if (f) break;
                        }
                    }
                    else
                    {
                        m3_FreeModule (module);
                    }
                }
                else
                {
                    free (copyC); /* ownership not transferred */
                    copyC = NULL;
                }
                m3_FreeRuntime (runtime);
                copyC = NULL; /* owned by runtime/module now (or freed above) */
            }
            else
            {
                free (copyC);
                copyC = NULL;
            }
            m3_FreeEnvironment (env);
        }
        else
        {
            free (copyC);
            copyC = NULL;
        }
    }

    return 0;
}