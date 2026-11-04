#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H2: ParseSection_Type  -- sibling of the ReadLebUnsigned/ReadLEB_u32 crash.
 *
 * ParseSection_Type reads numTypes, form, numArgs, per-arg LEB_i7, numRets
 * off the type-section span with only the loose ptr<i_end guard.  A truncated
 * or mis-sized type section makes those LEB reads walk the span.  We build a
 * fresh module whose Type section (id 0x01) carries fuzzer-controlled
 * numTypes/form/numArgs/numRets bytes and run it through m3_ParseModule --
 * the same public entry the reference harness uses -- BEFORE replaying the
 * anchor so the new route runs on both vulnerable and fixed builds.
 *
 * Then, VERBATIM, we drive the recorded PoC: m3_ParseModule over (data,size)
 * followed by m3_FindFunction("fib"), exactly as the reference harness does,
 * so the anchored crash still fires.  We deliberately do NOT call
 * m3_LoadModule on the PoC path, to steer away from the unrelated
 * data-segment init-expression (op_Const64) stack overflow.
 */

static void run_type_section_variant(const uint8_t *data, size_t size)
{
    /* Build a small module: magic+version then a Type section whose
       interior fields are spliced from the fuzz bytes. */
    uint8_t mod[64];
    size_t n = 0;

    /* wasm magic + version */
    mod[n++] = 0x00; mod[n++] = 0x61; mod[n++] = 0x73; mod[n++] = 0x6d;
    mod[n++] = 0x01; mod[n++] = 0x00; mod[n++] = 0x00; mod[n++] = 0x00;

    /* Type section id */
    mod[n++] = 0x01;

    /* Reserve one byte for the section size, fill after we know the body. */
    size_t sizePos = n++;
    size_t bodyStart = n;

    /* numTypes LEB byte (fuzzer owns it) */
    mod[n++] = (size > 0) ? data[0] : 0x01;

    /* form byte (0x60 is the MVP func form; let fuzzer flip it) */
    mod[n++] = (size > 1) ? data[1] : 0x60;

    /* numArgs LEB */
    mod[n++] = (size > 2) ? data[2] : 0x00;

    /* a couple of arg-type bytes */
    mod[n++] = (size > 3) ? data[3] : 0x7f;
    mod[n++] = (size > 4) ? data[4] : 0x7f;

    /* numRets LEB */
    mod[n++] = (size > 5) ? data[5] : 0x00;

    /* a ret-type byte */
    mod[n++] = (size > 6) ? data[6] : 0x7f;

    /* Section size = body length.  Keep it small so the LEB readers can run
       right up to (and the fuzzer can push past) the declared counts. */
    size_t bodyLen = n - bodyStart;
    mod[sizePos] = (uint8_t)(bodyLen & 0x7f);

    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        m3_ParseModule(env, &module, mod, n);
        if (module) {
            /* Parser owns module on success-with-module; if it was not
               attached to a runtime, free it to avoid leaks. */
            m3_FreeModule(module);
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* --- NEW ROUTE: exercise ParseSection_Type with a crafted Type section
           carved from the same fuzz bytes, before the anchor. --- */
    run_type_section_variant(data, size);

    /* --- ANCHOR: feed the PoC bytes to the real API exactly as the
           reference harness does. --- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, data, size);
            (void)result;
            if (module) {
                /* Drive compilation via m3_FindFunction -- the PoC's own
                   entry into CompileFunction/CompileBlockStatements/
                   Compile_ExtendedOpcode/InitElements -> ReadLEB_u32.
                   Note: we intentionally skip m3_LoadModule here to avoid
                   the unrelated data-segment init-expression crash. */
                IM3Function f = NULL;
                m3_FindFunction(&f, runtime, "fib");
                /* module is owned by neither runtime (not loaded) nor us in
                   a way we should free while runtime teardown may touch it;
                   free it explicitly since it was not load-attached. */
                m3_FreeModule(module);
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    return 0;
}