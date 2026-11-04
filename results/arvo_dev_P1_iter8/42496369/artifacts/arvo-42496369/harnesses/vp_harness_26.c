#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H2: ParseSection_Type
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule over a module whose
 * Type section (id 1) declares numTypes / numArgs / numRets that are large
 * relative to the actual bytes present in the section span. ParseSection_Type
 * hands those file-controlled counts straight to ReadLEB_u32 / ReadLEB_i7,
 * which advance *io_bytes with only the loose `ptr < i_end` guard. A truncated
 * or mis-sized section span makes those LEB readers walk to / past i_end.
 *
 * We DELIBERATELY stop after m3_ParseModule: we never call m3_LoadModule or
 * m3_FindFunction, so InitDataSegments / compilation (the unrelated
 * op_Const64 stack-overflow path) is never driven. All work stays inside the
 * section parser that owns the root-cause assumption.
 *
 * The fuzzer owns every field that matters inside the Type section, so the
 * section-size byte, numTypes, the per-type form byte, numArgs, numRets and
 * the type bytes can all be truncated / inflated independently. We do NOT
 * clamp these to safe values.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Build a wasm container in the harness: fixed magic + version so the
       library enters the section-parse dialect immediately, then a Type
       section (id 0x01) whose body is spliced straight from the fuzz bytes. */

    if (size < 1 || size > 256 * 1024)
        return 0;

    /* The Type section body is whatever the fuzzer provides. We emit a
       section-size LEB that we take from the first fuzz byte so the fuzzer
       can make the declared section length disagree with the real payload
       length (a mis-set i_end for the whole span). The remaining fuzz bytes
       are the section body proper: numTypes, form, numArgs, type bytes, etc. */

    uint8_t declaredSize = data[0];
    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    /* Header:
       00 61 73 6d   magic
       01 00 00 00   version
       01            section id = Type
       <declaredSize LEB (single byte)>  section size (fuzzer-controlled)
       <body...>                         Type section payload (fuzzer-owned)
    */

    static const uint8_t header[] = {
        0x00, 0x61, 0x73, 0x6d,
        0x01, 0x00, 0x00, 0x00,
        0x01            /* section id: Type */
    };

    /* encode declaredSize as a single LEB byte (strip high bit so it is a
       complete 7-bit value; the point is not correctness but that it can be
       larger or smaller than the real body) */
    uint8_t sizeByte = (uint8_t)(declaredSize & 0x7f);

    size_t moduleLen = sizeof(header) + 1 + bodyLen;
    if (moduleLen > 512 * 1024)
        return 0;

    uint8_t *module_bytes = (uint8_t *) malloc(moduleLen);
    if (!module_bytes)
        return 0;

    size_t off = 0;
    for (size_t i = 0; i < sizeof(header); ++i)
        module_bytes[off++] = header[i];
    module_bytes[off++] = sizeByte;
    for (size_t i = 0; i < bodyLen; ++i)
        module_bytes[off++] = body[i];

    IM3Environment env = m3_NewEnvironment();
    if (env)
    {
        IM3Module module = NULL;

        /* Same bytes-to-API mapping as the reference harness: hand the raw
           module buffer straight to m3_ParseModule with no length prefix and
           no re-encoding. This drives ParseSection_Type over our spliced
           Type section span. */
        M3Result result = m3_ParseModule(env, &module, module_bytes, (uint32_t) moduleLen);

        /* On success m3_ParseModule takes ownership of module_bytes (the
           module keeps a pointer into it), so we must NOT free module_bytes
           while the module is alive. We also do not load / find-function,
           deliberately leaving the data-segment / compile stages untouched.

           On parse failure (result != 0) the module was not produced and
           does not reference our buffer. */
        if (result == m3Err_none && module)
        {
            /* Parse succeeded and owns module_bytes via the module.
               Freeing the module releases its internal structures; the
               backing wasm bytes buffer is owned by the module in this
               project, so let FreeModule handle teardown and do not free
               module_bytes ourselves. */
            m3_FreeModule(module);
            module_bytes = NULL;
        }

        m3_FreeEnvironment(env);
    }

    if (module_bytes)
        free(module_bytes);

    return 0;
}