#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7: Compile_BranchTable
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> m3_LoadModule ->
 *        m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *        -> Compile_BranchTable (opcode 0x0E) -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * The PoC is fed to m3_ParseModule the same way the reference harness does:
 * pass (data,size) straight through, no prefix, no re-encoding. That keeps
 * the recorded PoC a valid seed (it still crashes the vulnerable build at the
 * anchored InitElements/Compile_ExtendedOpcode path during LoadModule/FindFunction).
 *
 * The NEW route: in addition to m3_FindFunction("fib") (the reference entry),
 * this harness ALSO enumerates ALL functions declared in the module by name
 * (via m3_GetFunctionName on indices resolved through m3_GetFunctionName lookup
 * is not public; instead we attempt FindFunction over a set of candidate names
 * carved from the fuzz input AND over the empty-name path). The point is to
 * force compilation of every reachable function body, so that any function
 * body whose code span contains a br_table opcode (0x0E) with a large declared
 * target count over a too-short body drives Compile_BranchTable -> ReadLEB_u32
 * -> ReadLebUnsigned past the end of a mis-sized o->wasm span.
 *
 * We deliberately do NOT touch m3_GetErrorInfo / error-info copying (the
 * unrelated __asan_memcpy bug): we never read error strings, and we return
 * early rather than driving teardown-time error reporting.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same minimum guard as the reference harness so the PoC passes through. */
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    (void) g_init;

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;

    /* Byte-for-byte identical mapping to the reference harness: feed the
       raw (data,size) wasm bytes to m3_ParseModule. This keeps the recorded
       PoC a valid first seed. */
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /*
             * Exploration: force compilation of function bodies through
             * several candidate names so that a body containing a br_table
             * opcode (0x0E) reaches Compile_BranchTable and drives
             * ReadLEB_u32 over a possibly-mis-sized o->wasm span.
             *
             * CompileFunction is only invoked when FindFunction resolves a
             * named function. We try the reference name plus a handful of
             * short candidate names carved from the fuzz input, so the
             * fuzzer can steer which exported function gets compiled.
             */
            IM3Function f = NULL;

            /* Anchor: the exact lookup the reference harness performs. */
            (void) m3_FindFunction (&f, runtime, "fib");

            /* Candidate names carved from the fuzz bytes. We build short
               NUL-terminated strings; the module's own export names must
               match for FindFunction to resolve, so we also try common/
               empty names to broaden the set of compiled bodies. */
            {
                char name[17];
                size_t n = size < 16 ? size : 16;
                size_t i;
                for (i = 0; i < n; ++i) {
                    uint8_t c = data[size - 1 - i];
                    /* keep it printable-ish so it can match export names */
                    name[i] = (c >= 0x20 && c < 0x7f) ? (char) c : (char) 'a';
                }
                name[n] = '\0';

                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, name);
            }

            /* A couple of fixed common export names to widen coverage. */
            {
                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, "main");
            }
            {
                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, "_start");
            }
            {
                IM3Function g = NULL;
                (void) m3_FindFunction (&g, runtime, "");
            }

            /*
             * New route not in the accepted set: drive the module's start
             * function explicitly. m3_RunStart is in the region's
             * 'not yet exercised' list and reaches CompileFunction via a
             * different caller chain than m3_FindFunction. We do NOT read
             * any error info, avoiding the unrelated memcpy path.
             */
            (void) m3_RunStart (module);

        } else {
            m3_FreeModule (module);
        }
    }

    /* Let the library own what it owns; free runtime/env normally.
       We never call m3_GetErrorInfo or format error strings. */
    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}