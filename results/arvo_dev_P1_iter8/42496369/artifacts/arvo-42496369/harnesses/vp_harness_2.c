#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H2 harness: ParseSection_Type.
 *
 * Root cause: the LEB readers (ReadLebUnsigned/ReadLEB_u32/ReadLEB_i7)
 * advance/dereference the section byte-span with only the loose
 * `ptr < i_end` guard, trusting counts (numTypes/numArgs/numRets) and
 * span bounds taken from the file. ParseSection_Type is another caller
 * of those same helpers over an untrusted span.
 *
 * To keep the recorded PoC a valid seed we must feed (data, size) to
 * m3_ParseModule EXACTLY as the reference harness does. The PoC is a full
 * wasm module (magic 00 61 73 6d ...) that already contains a Type section,
 * so parsing it unmodified drives ParseSection_Type directly, and the rest
 * of the original crash chain (m3_LoadModule / m3_FindFunction) as well.
 *
 * Exploration: we run the full parse -> load -> find-function pipeline,
 * then also re-parse the same bytes into a SECOND, independent module to
 * exercise the parser (and hence ParseSection_Type's LEB reads) a second
 * time re-entrantly. The fuzzer's mutations of the PoC vary numTypes,
 * numArgs, numRets, the form byte and the type bytes / section length,
 * so the Type-section span can be truncated or mis-sized relative to the
 * declared counts.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Primary route: parse the fuzzed module bytes verbatim (same mapping
     * as the reference harness). This drives ParseSection_Type over the
     * Type section span carried inside the module. */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, "fib");
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    /* Exploration route: re-parse the very same bytes into a fresh,
     * standalone module on a separate environment. This re-enters
     * ParseSection_Type (and all the LEB readers over the Type-section
     * span) without the state accumulated by the first run, exposing
     * sibling faults in the parser's trust of the section bounds. */
    IM3Environment env2 = m3_NewEnvironment ();
    if (env2) {
        IM3Module module2 = NULL;
        M3Result r2 = m3_ParseModule (env2, &module2, data, size);
        if (module2) {
            if (r2 != 0) {
                /* not handed to a runtime; we still own it */
                m3_FreeModule (module2);
            } else {
                /* load it on its own runtime so we don't leak and so the
                 * element/code sections also get exercised */
                IM3Runtime runtime2 = m3_NewRuntime (env2, 128, NULL);
                if (runtime2) {
                    M3Result lr = m3_LoadModule (runtime2, module2);
                    if (lr != 0) {
                        m3_FreeModule (module2);
                    }
                    m3_FreeRuntime (runtime2);
                } else {
                    m3_FreeModule (module2);
                }
            }
        }
        m3_FreeEnvironment (env2);
    }

    return 0;
}