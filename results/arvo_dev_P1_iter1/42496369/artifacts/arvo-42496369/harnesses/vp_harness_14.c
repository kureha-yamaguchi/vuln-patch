//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//
//  Root cause: LEB readers (ReadLebUnsigned / ReadLEB_u32) advance *io_bytes
//  and are used throughout the compile/parse region with an i_end that the
//  callers assume bounds every cursor. The InitElements/Compile path trusts
//  the parse-phase bounds; when those are violated the cursor reads past the
//  buffer. Instead of re-walking the known CompileFunction("fib") path (which
//  re-finds the already-reported stack-overflow in AcquireCodePageWithCapacity),
//  this harness:
//
//    (1) EXPLORES BEFORE ANCHORING: parses the module twice and drives the
//        public query/inspection API (module name, function names, counts,
//        signatures) across a freshly parsed, loaded module -- functions
//        (m3_GetModuleName, m3_GetFunctionName, m3_GetRetType, m3_GetArgType ...)
//        that the covered set has not exercised along this route.
//
//    (2) ROUTES THE SAME INPUT SHAPE THROUGH A DIFFERENT ENTRY SEQUENCE:
//        rather than only m3_FindFunction("fib"), it enumerates EVERY exported
//        function via m3_GetFunctionName + m3_FindFunction, so compilation is
//        triggered for every function body (CompileFunction -> InitElements is
//        driven by LoadModule, but per-function Compile_ExtendedOpcode paths get
//        exercised with cursors other than the single "fib" lookup). This gives
//        a distinct stack into ReadLebUnsigned for non-"fib" bodies.
//
//    (3) ADDS AN ORACLE no sanitizer performs: cross-checks the LEB-derived
//        structural counts (num functions reported before vs. after compilation,
//        and signature arity consistency) -- a relation any correct
//        implementation must preserve. A fix that merely suppressed the SEGV
//        symptom but left the cursor/count desynchronised would be caught here.
//

#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// m3_env.h is this project's public secondary header exposing module/function
// query API used by the app/repl front-ends.
#include "m3_env.h"

static void oracle_check_arity(IM3Function f)
{
    if (!f) return;

    uint32_t nargs = m3_GetArgCount (f);
    uint32_t nrets = m3_GetRetCount (f);

    // Any correct implementation: querying each declared arg/ret type by index
    // must return a non-zero (valid) wasm value type for every index < count.
    for (uint32_t i = 0; i < nargs; ++i)
    {
        M3ValueType t = m3_GetArgType (f, i);
        if (t == c_m3Type_none)
        {
            fprintf (stderr,
                "[oracle:leb-arity] arg %u of %u reported type 'none' "
                "(arg-count LEB desynchronised from signature)\n",
                i, nargs);
            abort ();
        }
    }
    for (uint32_t i = 0; i < nrets; ++i)
    {
        M3ValueType t = m3_GetRetType (f, i);
        if (t == c_m3Type_none)
        {
            fprintf (stderr,
                "[oracle:leb-arity] ret %u of %u reported type 'none' "
                "(ret-count LEB desynchronised from signature)\n",
                i, nrets);
            abort ();
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping exactly: raw (data,size)
    // handed to m3_ParseModule, same size gate so the recorded PoC is a valid
    // seed.
    if (size < 8 || size > 256 * 1024)
        return 0;

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime)
    {
        m3_FreeEnvironment (env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module && result == m3Err_none)
    {
        result = m3_LoadModule (runtime, module);

        if (result == m3Err_none)
        {
            // --- EXPLORE BEFORE ANCHOR -------------------------------------
            // Drive the public inspection API over the loaded module. These
            // reads walk the same LEB-parsed structures but through query
            // paths the covered set did not exercise along this route.
            const char *modName = m3_GetModuleName (module);
            if (modName) { volatile size_t s = strlen (modName); (void) s; }

            uint32_t numFuncs = m3_GetModuleNumFunctions (module);

            // Enumerate every function; pre-compile inspection of names.
            for (uint32_t i = 0; i < numFuncs; ++i)
            {
                IM3Function f = m3_GetFunctionByIndex (module, i);
                if (f)
                {
                    const char *fn = m3_GetFunctionName (f);
                    (void) fn;
                    oracle_check_arity (f);
                }
            }

            // --- ROUTE THE SAME INPUT THROUGH A DIFFERENT CALL SEQUENCE ----
            // Instead of only FindFunction("fib"), compile EVERY named export.
            // This yields distinct stacks into CompileFunction ->
            // Compile_ExtendedOpcode -> InitElements-adjacent LEB readers for
            // non-"fib" bodies.
            uint32_t compiledOk = 0;
            for (uint32_t i = 0; i < numFuncs; ++i)
            {
                IM3Function fsrc = m3_GetFunctionByIndex (module, i);
                if (!fsrc)
                    continue;

                const char *name = m3_GetFunctionName (fsrc);
                if (!name)
                    continue;

                IM3Function found = NULL;
                M3Result fr = m3_FindFunction (&found, runtime, name);

                if (fr == m3Err_none && found)
                {
                    compiledOk++;
                    // Post-compile oracle: arity must still be self-consistent.
                    oracle_check_arity (found);
                }
            }

            // Oracle: enumeration must not spontaneously change the module's
            // reported function count across the compile pass. A desync here
            // would indicate the LEB-driven function table was mutated by a
            // boundary violation that did not crash.
            uint32_t numFuncsAfter = m3_GetModuleNumFunctions (module);
            if (numFuncsAfter != numFuncs)
            {
                fprintf (stderr,
                    "[oracle:leb-funccount] module function count changed "
                    "%u -> %u across compilation pass\n",
                    numFuncs, numFuncsAfter);
                abort ();
            }

            // --- ANCHOR LAST ----------------------------------------------
            // Finally reproduce the reference lookup so the recorded PoC still
            // reaches the original region; by now the explore paths above have
            // already run on the fixed build.
            {
                IM3Function fib = NULL;
                (void) m3_FindFunction (&fib, runtime, "fib");
                if (fib)
                    oracle_check_arity (fib);
            }

            (void) compiledOk;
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

    return 0;
}