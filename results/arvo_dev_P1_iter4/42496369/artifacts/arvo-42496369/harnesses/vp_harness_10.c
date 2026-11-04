#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Try to drive compilation of every function the module exports/holds,
 * so operator compilers (Compile_Branch / Compile_BranchTable /
 * Compile_Load_Store / Compile_Get/SetLocal) run and call ReadLEB_u32
 * on function-body bounds (o->wasm / o->wasmEnd). H2 route. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping exactly:
       (data, size) is passed straight to m3_ParseModule, no re-encoding. */
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {

            /* Anchor: same as reference harness -- drive "fib" through
               m3_FindFunction -> CompileFunction -> CompileBlockStatements
               -> operator compiler -> ReadLEB_u32. This is the PoC's path. */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "fib");

            /* Exploration: the PoC's exported function is unlikely to be
               named "fib", so the reference harness may never compile it.
               Here we carve additional candidate names from the fuzz bytes
               and from a small fixed set, so that *some* function body is
               actually compiled -- reaching the operator compilers and
               ReadLEB_u32 over o->wasm/o->wasmEnd along the H2 route. */

            static const char *fixed_names[] = {
                "na", "main", "_start", "start", "f", "a",
                "run", "test", "func", "e", "", "0"
            };
            unsigned nfixed = (unsigned)(sizeof(fixed_names) / sizeof(fixed_names[0]));

            for (unsigned i = 0; i < nfixed; ++i) {
                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, fixed_names[i]);
            }

            /* Carve a name candidate directly from the fuzz bytes: this lets
               libFuzzer's mutations of the PoC steer which exported function
               gets compiled, varying the operator / immediate bytes that
               reach ReadLEB_u32. Build a NUL-terminated string (data is not
               guaranteed NUL-terminated). */
            {
                /* use the tail of the input as a name source -- the PoC
                   carries an export name near its end. */
                size_t name_len = 15;
                if (name_len > size) name_len = size;

                size_t off = size - name_len;
                char *name = (char *) malloc (name_len + 1);
                if (name) {
                    memcpy (name, data + off, name_len);
                    /* trim at first NUL / non-printable to form a plausible
                       identifier, but keep at least an empty string. */
                    size_t j = 0;
                    for (; j < name_len; ++j) {
                        unsigned char c = (unsigned char) name[j];
                        if (c < 0x20 || c >= 0x7f) break;
                    }
                    name[j] = '\0';

                    IM3Function h = NULL;
                    (void) m3_FindFunction (&h, runtime, name);
                    free (name);
                }

                /* also try a leading-byte-derived name so mutations near the
                   front also pick targets. */
                char head[8];
                size_t hl = size < 7 ? size : 7;
                size_t k = 0;
                for (; k < hl; ++k) {
                    unsigned char c = data[k];
                    if (c < 0x20 || c >= 0x7f) break;
                    head[k] = (char) c;
                }
                head[k] = '\0';
                IM3Function hh = NULL;
                (void) m3_FindFunction (&hh, runtime, head);
            }

        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}