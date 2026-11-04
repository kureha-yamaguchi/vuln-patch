#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "wasm3.h"

/*
 * H8: Compile_GetSetGlobal route.
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> m3_ParseModule / m3_LoadModule
 *          -> m3_InjectFunction  (NEW entry point, not used by other harnesses)
 *             -> CompileFunction -> CompileBlockStatements -> Compile_GetSetGlobal
 *                -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * We build a module that declares at least one global, then inject a function
 * whose body ends with a get_global (0x23) / set_global (0x24) opcode whose
 * index LEB is carved from (and controlled by) the fuzz bytes. When the body is
 * truncated right at that opcode, Compile_GetSetGlobal calls ReadLEB_u32 with
 * o->wasm at/over o->wasmEnd, exercising the same unguarded pointer walk as the
 * recorded crash, from a different caller.
 *
 * The main (data,size) buffer keeps the reference harness's bytes-to-API
 * mapping (passed straight to m3_ParseModule), so the recorded PoC remains a
 * valid seed; the injected body borrows fuzz bytes to vary the global branch.
 */

/* m3_InjectFunction is a project extension entry point not declared in wasm3.h */
extern M3Result m3_InjectFunction (IM3Module i_module,
                                   int32_t * io_functionIndex,
                                   const char * const i_signature,
                                   const uint8_t * const i_wasmBytes,
                                   bool i_doCompilation);

/* A tiny module that declares one i32 global, so get/set_global has a target. */
static const uint8_t g_module_with_global[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,   /* magic + version   */
    /* type section: one type () -> ()                                      */
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    /* function section: one function of type 0                             */
    0x03, 0x02, 0x01, 0x00,
    /* global section: one mutable i32 global = i32.const 0                 */
    0x06, 0x06, 0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b,
    /* code section: one trivial function body (end)                        */
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b
};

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

    /* ---- Anchor: parse+load the fuzzed bytes just like the reference ---- */
    {
        IM3Module module = NULL;
        M3Result r = m3_ParseModule(env, &module, data, size);
        if (module) {
            r = m3_LoadModule(runtime, module);
            if (r == m3Err_none) {
                IM3Function f = NULL;
                /* Drives CompileFunction/CompileBlockStatements on fuzz bytes */
                m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
    }

    /* ---- New route: inject a function hitting Compile_GetSetGlobal ---- */
    {
        IM3Environment env2 = m3_NewEnvironment();
        if (env2) {
            IM3Runtime rt2 = m3_NewRuntime(env2, 128, NULL);
            if (rt2) {
                IM3Module mod2 = NULL;
                M3Result r = m3_ParseModule(env2, &mod2,
                                            g_module_with_global,
                                            sizeof(g_module_with_global));
                if (mod2) {
                    r = m3_LoadModule(rt2, mod2);
                    if (r == m3Err_none) {
                        /*
                         * Build an injected code body:
                         *   [opcode 0x23/0x24] [fuzz-controlled LEB bytes...]
                         *
                         * We deliberately append only part (or a malformed
                         * stream) of the index LEB so that Compile_GetSetGlobal
                         * reaches ReadLEB_u32 with o->wasm near/over wasmEnd.
                         *
                         * The opcode choice and the LEB bytes are carved from
                         * the fuzz input and NOT clamped.
                         */
                        uint8_t opcode = (data[0] & 1) ? 0x24 : 0x23; /* set/get */

                        /* Number of LEB bytes to splice (0..rest of input). */
                        size_t avail = size - 1;
                        size_t leb_len = data[1] % (avail ? avail : 1);

                        size_t body_len = 1 + leb_len;
                        uint8_t *body = (uint8_t *) malloc(body_len ? body_len : 1);
                        if (body) {
                            body[0] = opcode;
                            if (leb_len) {
                                memcpy(body + 1, data + 2 >= data + size ? data : data + 2,
                                       0); /* placeholder, filled below */
                            }
                            /* Fill the LEB bytes from fuzz input, wrapping. */
                            for (size_t i = 0; i < leb_len; ++i) {
                                body[1 + i] = data[(2 + i) % size];
                            }

                            int32_t funcIndex = -1;
                            /*
                             * i_doCompilation = true -> CompileFunction runs
                             * immediately, taking us down the global branch.
                             */
                            m3_InjectFunction(mod2, &funcIndex, "v()",
                                              body, true);

                            free(body);
                        }
                    } else {
                        m3_FreeModule(mod2);
                    }
                }
                m3_FreeRuntime(rt2);
            }
            m3_FreeEnvironment(env2);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}