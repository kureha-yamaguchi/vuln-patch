#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H1 harness: InitElements -> ReadLEB_u32 -> ReadLebUnsigned.
 *
 * Anchor: an input that already starts with "\0asm" goes to m3_ParseModule
 * exactly as the reference harness passes it, so the recorded PoC stays a
 * valid seed.
 *
 * Variant: any other input is spliced into a harness-built module as the
 * ENTIRE element section (id 9), including its length LEB. The fuzzer then
 * owns the section length, numElementSegments, and every segment field
 * (table index, offset init-expr, numElements, function indices). That
 * exercises InitElements' trust in elementSection/elementSectionEnd and in
 * the counts it walks, from m3_LoadModule.
 *
 * New route: after loading, imports are resolved with m3_LinkRawFunction
 * (explicit "env"/"f" and the "*" wildcard), before m3_FindFunction
 * compiles the code.
 */

static const void * raw_stub (void * a, void * b, void * c, void * d)
{
    (void) a; (void) b; (void) c; (void) d;
    return NULL;   /* m3Err_none / m3ApiSuccess */
}

/* Everything before the element section (section ids 1,2,3,4,7, in order). */
static const uint8_t k_prefix[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,       /* magic + version */
    /* type section: 1 type, () -> () */
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    /* import section: env.f : func type 0 */
    0x02, 0x09, 0x01, 0x03, 'e', 'n', 'v', 0x01, 'f', 0x00, 0x00,
    /* function section: 1 local function of type 0 */
    0x03, 0x02, 0x01, 0x00,
    /* table section: 1 funcref table, min 1 */
    0x04, 0x04, 0x01, 0x70, 0x00, 0x01,
    /* export section: "fib" -> func 1 */
    0x07, 0x07, 0x01, 0x03, 'f', 'i', 'b', 0x00, 0x01,
    /* element section id; fuzz bytes (length LEB + payload) follow */
    0x09
};

/* Section after the element section: code section, body = call 0; end. */
static const uint8_t k_suffix[] = {
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x10, 0x00, 0x0b
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > 256 * 1024)
        return 0;

    const uint8_t * wasm = data;
    size_t wasmSize = size;
    uint8_t * built = NULL;

    int isRaw = (size >= 8 && data[0] == 0x00 && data[1] == 0x61 &&
                 data[2] == 0x73 && data[3] == 0x6d);

    if (!isRaw)
    {
        wasmSize = sizeof (k_prefix) + size + sizeof (k_suffix);
        built = (uint8_t *) malloc (wasmSize);
        if (!built)
            return 0;
        memcpy (built, k_prefix, sizeof (k_prefix));
        memcpy (built + sizeof (k_prefix), data, size);
        memcpy (built + sizeof (k_prefix) + size, k_suffix, sizeof (k_suffix));
        wasm = built;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (env)
    {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime)
        {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, wasm, (uint32_t) wasmSize);
            if (module)
            {
                /* m3_LoadModule -> InitElements walks the fuzz-owned element section */
                result = m3_LoadModule (runtime, module);
                if (result == m3Err_none)
                {
                    /* New route: resolve imports before compilation. */
                    m3_LinkRawFunction (module, "env", "f", "v()", (M3RawCall) raw_stub);
                    m3_LinkRawFunction (module, "*", "f", "v()", (M3RawCall) raw_stub);
                    m3_LinkRawFunction (module, "*", "fib", "i(i)", (M3RawCall) raw_stub);

                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                    (void) f;
                }
                else
                {
                    m3_FreeModule (module);
                }
            }
            (void) result;
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    free (built);
    return 0;
}