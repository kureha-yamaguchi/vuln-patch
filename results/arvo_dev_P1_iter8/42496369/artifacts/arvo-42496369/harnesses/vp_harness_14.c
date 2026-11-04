#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

/*
 * H6: Compile_CallIndirect — reach ReadLEB_u32 on o->wasm/o->wasmEnd via the
 * 0x11 (call_indirect) opcode dispatch during function compilation.
 *
 * New route into the region: we drive compilation through m3_RunStart
 * (which calls CompileFunction on the module's declared start function),
 * a public entry point no accepted harness uses as the compile driver.
 *
 * We keep the reference harness's byte-to-API mapping: the recorded PoC
 * bytes are handed verbatim to m3_ParseModule. Around that anchor we add
 * the m3_RunStart route so the fuzzer explores a distinct call path into
 * CompileFunction/CompileBlockStatements -> Compile_CallIndirect.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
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
    /* Same byte-to-API mapping as the reference harness: PoC bytes verbatim. */
    M3Result result = m3_ParseModule (env, &module, data, size);
    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            /*
             * New route: drive the start function's compilation via
             * m3_RunStart. If the parsed module declares a start section,
             * m3_RunStart -> CompileFunction -> CompileBlockStatements will
             * compile its body; a call_indirect (0x11) opcode in that body
             * dispatches into Compile_CallIndirect, which calls
             * ReadLEB_u32(&typeIndex, &o->wasm, o->wasmEnd) on a code span
             * that may be mis-sized/truncated — the H6 sibling site.
             *
             * This differs from m3_FindFunction: it does not need a named
             * export, it compiles whatever function the start section points
             * at, opening a distinct path into the same helper.
             */
            (void) m3_RunStart (module);

            /*
             * Also keep exploring the sibling compile path via a lookup, so
             * that modules without a start section still exercise
             * CompileFunction -> Compile_CallIndirect through a function body.
             * This runs on the fixed build (where the start-function crash is
             * gone) and lets mutations reach call_indirect bodies.
             */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "main");
            (void) m3_FindFunction (&f, runtime, "start");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}