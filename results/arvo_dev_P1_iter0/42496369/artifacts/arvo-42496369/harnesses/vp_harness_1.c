//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//
//  Root cause: ReadLebUnsigned / ReadLEB_u32 advance *io_bytes past i_end
//  when callers (InitElements, CompileFunction, CompileLocals, the extended
//  opcode compilers, etc.) hand them a bytes pointer / end pointer pair whose
//  bounds were derived from section sizes that the input controls.  The LEB
//  readers trust that io_bytes <= i_end on entry and that the ranges handed
//  down by the compile/load pipeline are consistent; a crafted module whose
//  section lengths disagree with the actual data drives a read off the end.
//
//  The reference harness only reaches this through the generic
//  Parse -> Load -> FindFunction("fib") path.  Here we keep the exact same
//  bytes->API mapping for m3_ParseModule (the recorded PoC is a raw wasm
//  module), but we EXPLORE the sibling call paths:
//    * m3_LoadModule        -> InitElements  (element-section LEB reads)
//    * m3_FindFunction      -> CompileFunction -> CompileBlockStatements
//                              -> Compile_ExtendedOpcode -> InitElements-style
//                              LEB reads, CompileLocals LEB reads
//    * m3_RunStart          -> CompileFunction (start function compile)
//    * multiple FindFunction lookups of different names, forcing compilation
//      of every function the module exposes, i.e. driving LEB reads through
//      as many compile entry points as possible.
//
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* A small set of lookup names to force compilation of whatever functions the
 * crafted module exposes.  m3_FindFunction triggers CompileFunction (and from
 * there CompileBlockStatements / Compile_ExtendedOpcode / CompileLocals, all of
 * which perform the LEB reads at the heart of the crash). */
static const char *const g_names[] = {
    "fib", "main", "_start", "start", "run", "f", "a", "test", "",
};

static void drive_module(IM3Environment env, const uint8_t *data, size_t size)
{
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    /* Same bytes->API mapping as the reference harness: raw (data,size). */
    M3Result result = m3_ParseModule(env, &module, data, size);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* module is now owned by the runtime */

            /* Sibling path 1: force compilation of many named functions.
             * Each successful lookup of an uncompiled function runs
             * CompileFunction -> the LEB-reading compile pipeline. */
            for (size_t i = 0; i < sizeof(g_names) / sizeof(g_names[0]); ++i) {
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, g_names[i]);
                /* Deliberately do not break on error: different names may
                 * resolve to different functions, each exercising a distinct
                 * compile path and distinct LEB ranges. */
            }

            /* Sibling path 2: run the start function, if any.  m3_RunStart
             * also routes through CompileFunction for the start index, a
             * caller the reference harness never exercises. */
            (void) m3_RunStart(module);
        } else {
            /* Not loaded -> runtime does not own it; free ourselves. */
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness size gate so the PoC remains valid. */
    if (size < 8 || size > 256 * 1024)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* Primary run: anchor on the exact PoC byte mapping. */
    drive_module(env, data, size);

    /* Re-entrant exploration: parse/load/compile a second time within the
     * same environment.  Any state left inconsistent by the first pass (e.g.
     * shared compilation scratch in the runtime) can surface a sibling of the
     * out-of-bounds LEB read along the re-entry path. A fresh runtime is used
     * inside drive_module each time, but environment-level reuse still varies
     * the path. */
    drive_module(env, data, size);

    m3_FreeEnvironment(env);
    return 0;
}