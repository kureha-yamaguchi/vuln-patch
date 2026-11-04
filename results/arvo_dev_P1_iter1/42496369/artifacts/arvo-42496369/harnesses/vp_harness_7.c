//
// Variant-analysis harness for wasm3 ReadLebUnsigned / InitElements root cause.
// Routes the same wasm input shape through m3_LoadModule (InitElements path)
// and adds a determinism oracle around the LEB-bounded section parsing.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// Parse + load a module from a private copy of the bytes, returning whether
// each stage succeeded. m3_ParseModule keeps a pointer into the supplied
// buffer, so the buffer must outlive the module; we keep it in *keep.
static void try_parse_load (const uint8_t *buf, size_t size,
                            int *parse_ok, int *load_ok)
{
    *parse_ok = 0;
    *load_ok  = 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment (env); return; }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, (uint32_t) size);

    if (module && result == m3Err_none)
    {
        *parse_ok = 1;

        // This is where InitElements runs: it drives ReadLEB_u32 over the
        // element section, trusting elementSectionEnd. This exercises the
        // same root cause along a path distinct from m3_FindFunction/Compile.
        M3Result lr = m3_LoadModule (runtime, module);
        if (lr == m3Err_none)
        {
            *load_ok = 1;
            // module is now owned by runtime; freed with runtime.
        }
        else
        {
            m3_FreeModule (module);
        }
    }
    else if (module)
    {
        m3_FreeModule (module);
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: feed (data,size)
    // straight to the parser. Keep the same size gate so the PoC is a valid seed.
    if (size < 8 || size > 256 * 1024)
        return 0;

    // Make two independent private copies so the two runs cannot alias the
    // same backing buffer (m3_ParseModule retains a pointer into it).
    uint8_t *copyA = (uint8_t *) malloc (size);
    uint8_t *copyB = (uint8_t *) malloc (size);
    if (!copyA || !copyB) { free (copyA); free (copyB); return 0; }
    memcpy (copyA, data, size);
    memcpy (copyB, data, size);

    int parseA = 0, loadA = 0;
    int parseB = 0, loadB = 0;

    // First run: this reaches InitElements/ReadLEB over the element section
    // without going through the already-walked Compile stack-overflow path.
    try_parse_load (copyA, size, &parseA, &loadA);

    // Second run on byte-identical input. A correct, bounds-respecting parser
    // is deterministic: the LEB reader's accept/reject decision for a given
    // byte sequence must not depend on heap layout or residual state. If the
    // parser reads past the section bounds into whatever happens to follow in
    // memory, the two runs can disagree.
    try_parse_load (copyB, size, &parseB, &loadB);

    // Oracle 1: parse determinism. No sanitizer checks this; it fires when
    // the bounded-read assumptions in ReadLebUnsigned are violated in a way
    // that reads non-deterministic memory rather than faulting outright.
    if (parseA != parseB)
    {
        fprintf (stderr,
                 "[oracle:parse-nondeterministic] identical bytes parsed "
                 "differently: runA=%d runB=%d\n", parseA, parseB);
        abort ();
    }

    // Oracle 2: load determinism, only meaningful when both parses succeeded.
    // InitElements consumes the element section via ReadLEB_u32; a consistent,
    // in-bounds parse must give a consistent load verdict.
    if (parseA && parseB && (loadA != loadB))
    {
        fprintf (stderr,
                 "[oracle:load-nondeterministic] identical module loaded "
                 "differently: loadA=%d loadB=%d\n", loadA, loadB);
        abort ();
    }

    free (copyA);
    free (copyB);
    return 0;
}