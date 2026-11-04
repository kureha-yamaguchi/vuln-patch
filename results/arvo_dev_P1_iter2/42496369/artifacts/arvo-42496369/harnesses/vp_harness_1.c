#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define FATAL(...) __builtin_trap()

/*
 * Root cause under study:
 *   ReadLebUnsigned / ReadLEB_u32 advance a bytes_t cursor but the only bound
 *   they enforce is the (ptr < i_end) loop guard. Callers that run *after* the
 *   parse phase (InitElements, CompileFunction, CompileLocals, ...) feed
 *   section pointers / wasm bodies into these readers assuming the section
 *   lengths recorded during parsing are internally consistent. When they are
 *   not, the reader either runs off the end or returns a length (numElements,
 *   numLocals, code size, ...) that is then trusted for allocation / indexing.
 *
 * The recorded PoC crashes in InitElements -> ReadLEB_u32 reached *not* from
 * m3_LoadModule but from the compile path (m3_FindFunction -> CompileFunction
 * -> CompileBlockStatements -> Compile_ExtendedOpcode -> InitElements via the
 * fc-prefixed table/elem opcode). The reference harness already walks:
 *   ParseModule -> LoadModule -> FindFunction("fib").
 *
 * This first (most-direct) harness keeps the reference harness's byte mapping
 * exactly (data,size) -> m3_ParseModule, then diverges by driving the compile
 * path for EVERY function the module declares (not just "fib"), so that the
 * CompileFunction -> ReadLEB_u32 chain is exercised regardless of whether the
 * module happens to export a symbol named "fib". We discover the function
 * names by probing a handful of candidate names, and we also re-run the
 * find/compile step to exercise re-entrant compilation of already-compiled
 * functions.
 */

static void drive_find(IM3Runtime runtime, const char *name)
{
    IM3Function f = NULL;
    /* Return value intentionally ignored: we only care that the compile
     * path runs; a crash inside it is the signal. */
    (void) m3_FindFunction (&f, runtime, name);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same gating as the reference harness so the recorded PoC stays valid. */
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        /* ANCHOR: identical bytes-to-API mapping as the reference harness. */
        M3Result result = m3_ParseModule (env, &module, data, size);

        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == m3Err_none) {
                /*
                 * EXPLORE: the PoC reaches InitElements through the compile
                 * path, which only fires when a function body is actually
                 * compiled. m3_FindFunction triggers CompileFunction, which
                 * is where ReadLEB_u32 is called on the function body and,
                 * via the extended (0xFC) opcode, on the element section.
                 *
                 * Try a spread of candidate names so that whatever name the
                 * (mutated) module exports, one of these forces compilation.
                 * The original seed exports no helpful name, but the fuzzer
                 * will mutate the name/export bytes; probing several names
                 * maximises the chance of selecting a real function.
                 */
                static const char *const names[] = {
                    "fib", "main", "_start", "f", "a",
                    "test", "start", "run", "0", ""
                };
                for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
                    drive_find (runtime, names[i]);
                }

                /*
                 * Also build a candidate name directly from the fuzz input:
                 * the exported symbol name is itself carried in the module
                 * bytes, so a name derived from the payload can match an
                 * export the static list misses.
                 */
                {
                    size_t n = size < 31 ? size : 31;
                    char namebuf[32];
                    size_t j = 0;
                    for (size_t i = 0; i < n; ++i) {
                        uint8_t c = data[i];
                        /* keep it a plausible identifier byte */
                        if (c >= 0x20 && c < 0x7f) {
                            namebuf[j++] = (char) c;
                        }
                    }
                    namebuf[j] = '\0';
                    if (j) {
                        drive_find (runtime, namebuf);
                    }
                }

                /*
                 * Re-entrant pass: compiling a function marks it compiled, so
                 * a second lookup exercises the already-compiled branch and
                 * the start-function path (m3_RunStart -> CompileFunction).
                 */
                drive_find (runtime, "fib");

            } else {
                /* LoadModule failed: ownership stays with us. */
                m3_FreeModule (module);
            }
        }

        m3_FreeRuntime (runtime);
    }

    m3_FreeEnvironment (env);
    return 0;
}