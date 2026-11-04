#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7 route: drive the module through m3_FindFunction with MULTIPLE, fuzzer-owned
 * function names rather than the single hard-coded "fib" the reference harness
 * uses. Each distinct name is a distinct lookup that can resolve to a different
 * (uncompiled) function and re-enter CompileFunction -> CompileBlockStatements
 * -> Compile_ExtendedOpcode -> InitElements-style LEB reads. A module with a
 * start section also triggers m3_RunStart -> CompileFunction from inside
 * m3_FindFunction, giving a second compile entry per lookup.
 *
 * New project functions called that no accepted harness combo exercises along
 * this route: m3_GetFunctionName, m3_GetModuleName, and iterating function
 * lookup by arbitrary name string (ForEachModule/v_FindFunction via
 * m3_FindFunction with fuzzer-controlled names). We also probe repeated,
 * re-entrant compilation by looking up several names in sequence on the same
 * loaded module.
 *
 * The container is the raw wasm the fuzzer mutates (same bytes-to-API mapping as
 * the reference harness: (data, size) handed straight to m3_ParseModule). We do
 * not re-encode the PoC; we only vary which names we ask for afterwards, carved
 * from the input tail.
 */

/* These are declared in wasm3.h (public API). */
/* cstr_t m3_GetFunctionName (IM3Function i_function); */
/* const char* m3_GetModuleName (IM3Module i_module); */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == NULL) {
            /*
             * Carve a set of lookup names from the input tail. Each name is a
             * distinct public entry into m3_FindFunction -> CompileFunction;
             * a module whose start section was parsed will also fire
             * m3_RunStart from inside m3_FindFunction on the first successful
             * lookup. We give the fuzzer the whole range of name bytes.
             */

            /* Name 1: fixed, keeps the PoC's own route reachable as an anchor. */
            {
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, "fib");
                if (f) {
                    /* exercise an uncovered accessor along this route */
                    (void) m3_GetFunctionName(f);
                }
            }

            /*
             * Names 2..N: carved from the fuzz bytes. We derive several short
             * NUL-terminated candidate names so mutations steer different
             * function lookups, each potentially compiling a different body.
             */
            {
                /* Use up to 4 bytes from the input tail to pick name lengths. */
                size_t base = (size > 16) ? (size - 16) : 0;
                unsigned rounds = 4;

                for (unsigned r = 0; r < rounds; ++r) {
                    size_t off = base + (size_t)r * 4;
                    if (off >= size) off = (size > 0) ? (size - 1) : 0;

                    /* name length in [1,15] derived from a byte */
                    size_t nlen = 1 + (size_t)(data[off] & 0x0f);
                    if (off + 1 + nlen > size) {
                        if (off + 1 >= size) break;
                        nlen = size - (off + 1);
                        if (nlen == 0) break;
                    }

                    char *name = (char *) malloc(nlen + 1);
                    if (!name) break;

                    for (size_t k = 0; k < nlen; ++k) {
                        uint8_t c = data[off + 1 + k];
                        /* keep printable-ish, avoid embedded NUL so the whole
                           carved span is used as the name */
                        if (c == 0) c = (uint8_t)('a' + (k & 7));
                        name[k] = (char) c;
                    }
                    name[nlen] = '\0';

                    IM3Function f = NULL;
                    M3Result fr = m3_FindFunction(&f, runtime, name);
                    (void) fr;
                    if (f) {
                        cstr_t fn = m3_GetFunctionName(f);
                        (void) fn;
                    }

                    free(name);
                }
            }

            /* Query the module name (uncovered accessor) to touch module metadata
               built during parse/load. */
            {
                const char *mn = m3_GetModuleName(module);
                (void) mn;
            }

            /* Module is owned by the runtime now; do not free it. */
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}