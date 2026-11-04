//
//  Sibling-bug harness for wasm3 ReadLebUnsigned root cause.
//
//  Root cause (from crash report): ReadLebUnsigned advances a byte pointer
//  through a buffer whose end (i_end) is trusted to bound it, but callers
//  (InitElements via ReadLEB_u32, and the whole CompileFunction / extended
//  opcode chain) hand it section/wasm pointers that are not always kept in
//  sync with the actual allocation. When the element section / function body
//  end pointer is wrong, ReadLebUnsigned reads past the allocation -> SEGV.
//
//  The original PoC drove this via:
//    m3_ParseModule -> m3_LoadModule (InitElements) ...
//    and m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
//    Compile_ExtendedOpcode -> ... -> ReadLEB_u32 -> ReadLebUnsigned
//
//  This harness keeps the reference harness's bytes->API mapping (raw
//  (data,size) straight into m3_ParseModule, no re-encoding, so the recorded
//  PoC stays valid) and then EXPLORES around the anchor by:
//    - still loading the module (InitElements path), AND
//    - not stopping at the first "fib": try several function names so the
//      compiler is driven over whatever function the fuzzed module defines,
//      reaching CompileFunction / Compile_ExtendedOpcode along more paths, AND
//    - re-parsing and compiling in a fresh runtime (re-entrant use) to shake
//      out state that depends on sync between end pointers and allocations.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

// A spread of candidate function names. The reference harness only ever asks
// for "fib"; by trying export-like and generic names we increase the chance
// that ForEachModule actually finds a function and drives CompileFunction ->
// CompileBlockStatements -> Compile_ExtendedOpcode -> ReadLEB_u32 ->
// ReadLebUnsigned, which is exactly the under-fuzzed region.
static const char * const g_names[] = {
    "fib",
    "main",
    "_start",
    "start",
    "f",
    "test",
    "run",
    "memory",
    "table",
    "0",
    "",
};

static void drive_once (const uint8_t *data, size_t size, const char *name)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return;
    }

    IM3Module module = NULL;
    // Keep the exact bytes->API mapping of the reference harness: the raw
    // fuzz buffer is the wasm module, no length prefix, no re-encoding.
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        // m3_LoadModule runs InitElements (one crash path).
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            // m3_FindFunction -> CompileFunction -> ... (the other path).
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, name);
            // Deliberately do not CallV: compilation is where ReadLeb* runs.
        } else {
            // On load failure the module is still owned by us.
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bounds as the reference harness so the recorded PoC is in-range.
    if (size < 8 || size > 256 * 1024)
        return 0;

    // Carve one selector byte from the tail (does not disturb the leading
    // wasm magic/header the parser needs) to pick which function name to
    // probe this run. This lets the fuzzer's mutations steer which
    // CompileFunction path we drive, while the body stays (data,size).
    size_t ncand = sizeof(g_names) / sizeof(g_names[0]);
    size_t sel = (size_t)data[size - 1] % ncand;

    // Anchor: the exact original path with the chosen name.
    drive_once (data, size, g_names[sel]);

    // Explore: also drive the "fib" path (the original) regardless, so the
    // recorded PoC's exact call is always reproduced even when the selector
    // picks a different name after mutation.
    if (sel != 0)
        drive_once (data, size, g_names[0]);

    return 0;
}