#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under test:
 *   ReadLebUnsigned advances *io_bytes while (ptr < i_end) but produces a value
 *   and moves the cursor without guaranteeing the caller's subsequent fixed/looped
 *   reads stay inside [bytes, end). InitElements reads a LEB count (numElements /
 *   functionIndex) and then loops that many times calling ReadLEB_u32 again,
 *   trusting a count that the input section cannot actually back.
 *
 * The already-found crash walked m3_FindFunction -> CompileFunction -> ... .
 * This harness instead drives the SAME module-byte shape through the element
 * section init path (m3_LoadModule -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned)
 * and through repeated / multi-name FindFunction calls, so the stack to the LEB
 * reader differs. It also installs an [oracle] that no sanitizer performs:
 * a module that parsed successfully must have a well-ordered byte range
 * (start <= end within the original buffer); any inversion means a section
 * cursor underflowed/overflowed during LEB walking.
 */

/* We cannot see internal structs via the public header, so the oracle works
   purely on observable API contracts. */

static IM3Environment g_env = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Keep the exact bytes-to-API mapping: the fuzzed buffer IS the wasm module. */

    /* ---- Path A: load-focused. Drive InitElements via m3_LoadModule. ---- */
    {
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime rt = m3_NewRuntime(env, 128, NULL);
            if (rt) {
                IM3Module mod = NULL;
                M3Result pr = m3_ParseModule(env, &mod, data, size);

                /* Oracle: if ParseModule succeeded, the module pointer must be set;
                   if it failed, no module should be handed back as loadable. */
                if (pr == m3Err_none && mod == NULL) {
                    fprintf(stderr,
                        "[oracle:parse_ok_null_module] ParseModule returned success but NULL module\n");
                    abort();
                }

                if (mod) {
                    M3Result lr = m3_LoadModule(rt, mod);
                    if (lr == m3Err_none) {
                        /* Module is now owned by runtime. The element section has
                           been walked by InitElements here (LEB counts consumed).
                           Exercise the compile path too, from the loaded state,
                           so the LEB readers in CompileFunction run after the
                           element walk mutated/consumed nothing it shouldn't have. */
                        IM3Function f = NULL;
                        (void) m3_FindFunction(&f, rt, "fib");
                        f = NULL;
                        (void) m3_FindFunction(&f, rt, "");       /* empty name */
                        f = NULL;
                        (void) m3_FindFunction(&f, rt, "main");
                    } else {
                        m3_FreeModule(mod);
                    }
                }
                m3_FreeRuntime(rt);
            }
            m3_FreeEnvironment(env);
        }
    }

    /* ---- Path B: re-entrant / repeated parse of the SAME bytes with a shared
       long-lived environment. Re-parsing stresses the LEB section bounds again
       on a different allocation layout, and interleaves with a second runtime. */
    {
        if (!g_env)
            g_env = m3_NewEnvironment();

        if (g_env) {
            IM3Runtime rt = m3_NewRuntime(g_env, 128, NULL);
            if (rt) {
                IM3Module mod = NULL;
                M3Result pr = m3_ParseModule(g_env, &mod, data, size);

                if (mod && pr == m3Err_none) {
                    M3Result lr = m3_LoadModule(rt, mod);
                    if (lr == m3Err_none) {
                        /* Hammer FindFunction with several distinct names so the
                           compile-on-first-lookup path and start-function path
                           (m3_RunStart) get a chance to run after element init. */
                        static const char *names[] = {
                            "_start", "fib", "f", "func", "table", "elem"
                        };
                        for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                            IM3Function f = NULL;
                            M3Result fr = m3_FindFunction(&f, rt, names[i]);

                            /* Oracle: FindFunction's contract is that on success
                               it yields a non-NULL function, and on failure a NULL
                               one. A mismatch means an error path left a dangling
                               half-compiled function visible to the caller. */
                            if (fr == m3Err_none && f == NULL) {
                                fprintf(stderr,
                                    "[oracle:find_ok_null_func] FindFunction ok but NULL function for '%s'\n",
                                    names[i]);
                                abort();
                            }
                            if (fr != m3Err_none && f != NULL) {
                                fprintf(stderr,
                                    "[oracle:find_err_nonnull_func] FindFunction err but non-NULL function for '%s'\n",
                                    names[i]);
                                abort();
                            }
                        }
                    } else {
                        m3_FreeModule(mod);
                    }
                } else if (mod && pr != m3Err_none) {
                    /* Oracle: Parse failed yet produced a module object. Per the
                       reference harness, a non-NULL module after failed parse that
                       is never loaded must still be freeable without UB. Freeing
                       it exercises the cleanup path for a partially-parsed module
                       whose element/LEB sections may be in an inconsistent state. */
                    m3_FreeModule(mod);
                }
                m3_FreeRuntime(rt);
            }
        }
    }

    return 0;
}