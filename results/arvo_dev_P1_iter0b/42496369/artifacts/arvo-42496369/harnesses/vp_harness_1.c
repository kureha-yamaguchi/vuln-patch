//
// Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//
// ROOT CAUSE (from the crash report): ReadLebUnsigned / ReadLEB_u32 only guard
// `ptr < i_end` at loop entry. When callers pass an io_bytes cursor that has
// already advanced past i_end (bytes > end), the `while (ptr < i_end)` is false
// so the loop body never runs and it harmlessly returns underrun — BUT the real
// problem is that higher frames (InitElements, Compile_ExtendedOpcode via the
// compiler, etc.) hand ReadLEB_u32 a `bytes`/`io_module->elementSection` pointer
// whose bounds were derived from a mis-parsed/mis-sized section. The section
// pointers (elementSection .. elementSectionEnd) can be left in a state where
// `end` is NOT a valid upper bound for `bytes`, so `ptr < i_end` compares against
// a bogus boundary and the dereference `*(ptr++)` walks off the mapped region ->
// SEGV. The same under-validation of the (bytes,end) pair feeds EVERY ReadLEB_u32
// call reachable from LoadModule (InitElements) and from FindFunction->
// CompileFunction->CompileBlockStatements->Compile_ExtendedOpcode (the extended
// opcode table / element-init read).
//
// The reference harness only parses+loads and then looks up "fib". To probe
// siblings of the same root cause we:
//   (a) keep the EXACT bytes-to-API mapping (data,size) -> m3_ParseModule, so
//       the recorded PoC stays a valid seed (anchor);
//   (b) drive the loaded module deeper through MORE ReadLEB_u32 call sites than
//       the reference harness does: we try compiling EVERY exported/named-ish
//       function we can name, which routes through CompileFunction ->
//       CompileBlockStatements -> Compile_ExtendedOpcode -> InitElements-style
//       LEB reads, and we also exercise the LoadModule path (which runs
//       InitElements) plus repeated lookups to re-enter the compiler.
//
// Everything goes through the project's real public API in wasm3.h.
//

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

// A spread of candidate function names to drive m3_FindFunction -> CompileFunction
// along different lookup/compile paths. Each successful name opens a fresh route
// into the LEB-reading compiler frames named in the crash stack.
static const char * const g_names[] = {
    "fib", "main", "_start", "start", "test", "f", "run", "call",
    "a", "b", "func", "_main", "init", "memory", "table", "elem",
};

static void drive_function_lookups(IM3Runtime runtime, const uint8_t *data, size_t size)
{
    // 1) Static candidate names.
    for (size_t i = 0; i < sizeof(g_names)/sizeof(g_names[0]); ++i) {
        IM3Function f = NULL;
        // Re-enter the compiler for each name; CompileFunction runs ReadLEB_u32
        // over the function body (and the extended-opcode / element paths).
        (void) m3_FindFunction(&f, runtime, g_names[i]);
        if (f) {
            // Found and (if uncompiled) compiled above. Re-lookup to exercise the
            // already-compiled branch too (re-entrant use).
            IM3Function f2 = NULL;
            (void) m3_FindFunction(&f2, runtime, g_names[i]);
        }
    }

    // 2) A name carved from the fuzz input itself, so mutation can steer which
    //    exported function gets compiled (and thus which LEB streams are read).
    if (size > 2) {
        size_t nlen = data[0] % 32u;
        if (nlen > 0 && nlen < size - 1) {
            char *name = (char *) malloc(nlen + 1);
            if (name) {
                memcpy(name, data + 1, nlen);
                // Sanitize into something name-like but don't re-encode payload.
                for (size_t i = 0; i < nlen; ++i) {
                    if (name[i] == '\0') name[i] = '_';
                }
                name[nlen] = '\0';
                IM3Function f = NULL;
                (void) m3_FindFunction(&f, runtime, name);
                free(name);
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bounds the reference harness uses, so the recorded PoC (100 bytes)
    // flows through unchanged.
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;

        // ANCHOR: identical bytes-to-API mapping as the reference harness.
        M3Result result = m3_ParseModule(env, &module, data, size);

        if (module) {
            // m3_LoadModule runs InitElements -> ReadLEB_u32 over the element
            // section (one of the crash frames). This is the sibling path that
            // reads LEBs during load rather than during compile.
            result = m3_LoadModule(runtime, module);

            if (result == m3Err_none) {
                // module is now owned by runtime; drive the compile paths.
                // CompileFunction -> CompileBlockStatements ->
                // Compile_ExtendedOpcode / Compile_Operator all funnel into
                // ReadLEB_u32 over (o->wasm, o->wasmEnd).
                drive_function_lookups(runtime, data, size);

                // Re-enter FindFunction with an empty and a long name to hit
                // other lookup edge cases that still reach CompileFunction when
                // a start function exists (m3_RunStart -> CompileFunction).
                {
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "");
                }
            } else {
                // Load failed: module not transferred, free it ourselves.
                m3_FreeModule(module);
            }
        }

        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);
    return 0;
}