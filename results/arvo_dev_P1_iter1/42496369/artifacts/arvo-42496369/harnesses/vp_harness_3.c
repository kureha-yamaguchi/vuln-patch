#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include "m3_env.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Internal compiler entry point (defined in source/m3_compile.c, used by m3_env.c).
M3Result CompileFunction (IM3Function io_function);

// Root cause under study: while compiling a function body, a malformed opcode
// sequence (e.g. an 0xFC-prefixed extended opcode whose second byte is out of
// range) leads the compiler to dispatch through a bogus compiler pointer or to
// read LEB immediates out of bounds.
//
// The reference harness only reaches the compiler through
// m3_FindFunction("fib"). This harness instead drives CompileFunction
// directly on every function body the module defines, in an order chosen by
// the input, before making the anchored lookup. That exercises the same
// faulty decode path from a different entry and on bodies the name lookup
// never touches.

static void compile_all (IM3Module module, int reverse)
{
    if (!module || !module->functions) return;

    u32 n = module->numFunctions;
    for (u32 k = 0; k < n; ++k)
    {
        u32 i = reverse ? (n - 1 - k) : k;
        IM3Function f = & module->functions [i];

        if (!f->wasm) continue;     // imported / body missing
        if (f->compiled) continue;  // already done

        M3Result r = CompileFunction (f);

        if (r == m3Err_none && f->compiled == NULL)
        {
            fprintf (stderr, "[oracle:compiled-null] CompileFunction succeeded for func %u but compiled==NULL\n", i);
            abort ();
        }
        if (r != m3Err_none && r == NULL)
        {
            // unreachable, keeps compiler quiet
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    // Selector taken from the last byte without altering the module bytes.
    uint8_t sel = data [size - 1];
    int reverse = sel & 1;
    uint32_t stackSize = (sel & 2) ? 64 * 1024 : 128;

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime (env, stackSize, NULL);
    if (runtime)
    {
        IM3Module module = NULL;
        result = m3_ParseModule (env, &module, data, size);
        if (module)
        {
            result = m3_LoadModule (runtime, module);
            if (result == m3Err_none)
            {
                // EXPLORE: compile every defined function body directly.
                compile_all (module, reverse);

                // Second pass: anything that failed is retried (state of
                // runtime->compilation is reset on each call) — exercises
                // re-entrant use of the compiler on the same parsed module.
                compile_all (module, !reverse);

                // ANCHOR: the reference lookup.
                IM3Function f = NULL;
                result = m3_FindFunction (&f, runtime, "fib");
                if (result == m3Err_none && f && !f->compiled)
                {
                    fprintf (stderr, "[oracle:find-uncompiled] m3_FindFunction returned uncompiled function\n");
                    abort ();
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