#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// H7: ParseSection_Type sibling route.
//
// Anchor: feed the raw fuzz bytes to m3_ParseModule EXACTLY as the reference
// harness does (data, size), so the recorded PoC still reaches the known crash
// through LoadModule/FindFunction.
//
// Explore: before the anchored run, drive the SAME fuzz bytes through a second
// synthesized module whose Type section (id 0x01) carries fuzzer-owned LEB
// numTypes / numArgs / numRets counts right at the buffer edge. This exercises
// ParseSection_Type's ReadLEB_u32 / VLA path against i_end -- a sibling site that
// makes the same unchecked-cursor assumption as ReadLebUnsigned.

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    // ---- Exploration route: synthesize a module with a crafted Type section ----
    // Use the fuzz bytes to fill the count/form fields of a Type section placed
    // right at the end of a small buffer, so decode easily walks the cursor to i_end.
    {
        // Carve controlling bytes from the tail of the input (leave head intact for anchor).
        // We take up to 16 bytes of payload for the Type section body.
        size_t take = size;
        if (take > 16) take = 16;

        // Build: \0asm + version + Type section (id 0x01) with a LEB-encoded length
        // and body made of fuzz bytes. The body supplies numTypes, form, numArgs,
        // argTypes, numRets, etc. as raw LEB bytes - fuzzer owns them all.
        uint8_t mod[8 + 2 + 16];
        size_t p = 0;
        mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d; // \0asm
        mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00; // version 1

        mod[p++] = 0x01;             // section id: Type
        mod[p++] = (uint8_t)take;    // section payload length (LEB, single byte)

        // splice fuzz bytes as the section body (numTypes / form / numArgs / numRets ...)
        for (size_t i = 0; i < take; ++i) {
            mod[p++] = data[i];
        }

        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, mod, p);
            (void)r;
            if (module) {
                // ParseModule took ownership on success; on failure path it may not.
                // Attach to a runtime to continue the route, then free via runtime.
                IM3Runtime rt = m3_NewRuntime(env, 1024, NULL);
                if (rt) {
                    M3Result lr = m3_LoadModule(rt, module);
                    if (lr != m3Err_none) {
                        m3_FreeModule(module);
                    }
                    m3_FreeRuntime(rt);
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeEnvironment(env);
        }
    }

    // ---- Anchor route: EXACTLY the reference harness byte-to-API mapping ----
    {
        M3Result result = m3Err_none;
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                result = m3_ParseModule(env, &module, data, size);
                if (module) {
                    result = m3_LoadModule(runtime, module);
                    if (result == m3Err_none) {
                        IM3Function f = NULL;
                        result = m3_FindFunction(&f, runtime, "fib");
                        (void)f;
                    } else {
                        m3_FreeModule(module);
                    }
                }
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
    }

    return 0;
}