#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAXWASM (256*1024)

/* Oracle: parsing the identical bytes twice must agree on acceptance.
   The LEB-driven section parse (InitElements/CompileFunction path) is
   deterministic for a given byte string; a divergence means parser state
   leaked across runs or an out-of-bounds LEB read produced a value-dependent
   control-flow decision that no sanitizer flags as a crash. */

static int parse_and_load (const uint8_t *data, size_t size,
                           const char * const *names, size_t numNames)
{
    int loaded_ok = 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return -1;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment (env); return -1; }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module)
    {
        /* m3_LoadModule walks the element section -> InitElements
           -> ReadLEB_u32 -> ReadLebUnsigned. Same root-cause frame,
           reached WITHOUT going through m3_FindFunction/CompileFunction. */
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none)
        {
            loaded_ok = 1;

            /* Drive the compile path repeatedly through different names.
               Each successful lookup forces CompileFunction ->
               CompileBlockStatements -> Compile_ExtendedOpcode ->
               InitElements-style extended-opcode LEB reads. Re-entrant
               compilation reuses the runtime->compilation scratch state,
               a different call order than the reference harness. */
            for (size_t i = 0; i < numNames; ++i)
            {
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, names[i]);
                if (f)
                {
                    /* second lookup of a now-compiled function exercises
                       the already-compiled branch of m3_FindFunction */
                    IM3Function f2 = NULL;
                    (void) m3_FindFunction (&f2, runtime, names[i]);
                }
            }
        }
        else
        {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return loaded_ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXWASM)
        return 0;

    /* Keep the reference harness's bytes->API mapping intact so the
       recorded PoC remains a valid seed: the whole (data,size) buffer
       is the wasm module, passed straight to m3_ParseModule. */

    /* Derive a few candidate function names from the tail of the input so
       mutations can steer which function gets compiled. These are only
       lookup keys; carving them does not re-encode the module bytes. */
    const char *names[4];
    char namebuf[4][32];

    static const char *fallback[4] = { "fib", "main", "_start", "f" };

    for (int i = 0; i < 4; ++i)
    {
        size_t off = size > 16 ? (size - 16 + (size_t)i * 3) : 0;
        size_t j = 0;
        while (j < sizeof(namebuf[i]) - 1 && off < size)
        {
            uint8_t c = data[off++];
            /* restrict to a readable identifier charset */
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_')
                namebuf[i][j++] = (char)c;
            else
                break;
        }
        namebuf[i][j] = '\0';
        names[i] = (j > 0) ? namebuf[i] : fallback[i];
    }

    int r1 = parse_and_load (data, size, names, 4);

    /* Metamorphic / determinism oracle: an identical byte string must
       produce an identical load verdict. If the second pass disagrees,
       some decision inside the LEB-driven section/compile walk depended
       on memory outside the module buffer (an OOB LEB read producing a
       value that differs run-to-run) -- a silent sibling of the SEGV. */
    int r2 = parse_and_load (data, size, names, 4);

    if (r1 >= 0 && r2 >= 0 && r1 != r2)
    {
        fprintf(stderr,
            "[oracle:load-determinism] m3_LoadModule verdict changed across "
            "identical inputs: %d vs %d\n", r1, r2);
        abort();
    }

    return 0;
}