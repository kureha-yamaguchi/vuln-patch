#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H5: ParseSection_Import route into ReadLebUnsigned.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> ParseSection_Import
 *        -> ReadLEB_u32 / Read_utf8 -> ReadLebUnsigned
 *
 * We build the wasm container ourselves: magic + version + a section id 2
 * (import section). The section's declared payload length, the numImports
 * LEB, each import's module/field utf8 length LEBs, the kind byte, and the
 * per-kind sub LEBs (typeIndex for function imports, waType/isMutable for
 * global imports, memory limits) are all carved from the fuzz input and
 * handed straight through. A section whose declared length is short relative
 * to numImports (or whose per-import sub-reads run off the end) drives
 * ParseSection_Import's i_bytes pointer up to / past i_end, exercising the
 * same unguarded LEB-reader assumption as the PoC but from the parse side.
 *
 * The fuzzer owns everything after the fixed 8-byte prefix, so the recorded
 * PoC's own tail bytes still flow into the import payload under mutation.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Carve a few control bytes, then treat the rest as the raw import
     * section payload. We deliberately do NOT clamp numImports or the inner
     * LEBs to "safe" values: the section-length field we emit is derived from
     * the fuzz bytes independently of the actual payload length, so the
     * reader can be pointed at or past the end. */

    size_t off = 0;

    /* control byte 0: how much of the remaining payload we actually include
     * vs. what length we DECLARE in the section header. This decouples the
     * declared length from the real buffer so bounds can go stale. */
    uint8_t lenCtrl = data[off++];

    const uint8_t *payload = data + off;
    size_t payloadAvail = size - off;

    /* Declared section length: a fuzz-driven value, intentionally allowed to
     * mismatch the real payload size. */
    uint32_t declaredLen = (uint32_t)payloadAvail;
    if (lenCtrl & 0x80) {
        /* declare a shorter section than we provide */
        declaredLen = (uint32_t)(payloadAvail / 2);
    } else if (lenCtrl & 0x40) {
        /* declare a longer section than we provide (truncated payload) */
        declaredLen = (uint32_t)payloadAvail + (lenCtrl & 0x3f) + 1;
    }

    /* Encode declaredLen as a LEB128 (max 5 bytes for u32). */
    uint8_t lenLeb[5];
    size_t lenLebCount = 0;
    {
        uint32_t v = declaredLen;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            lenLeb[lenLebCount++] = b;
        } while (v && lenLebCount < 5);
    }

    /* Total module = 8 (magic+version) + 1 (section id) + lenLebCount + payload */
    size_t modSize = 8 + 1 + lenLebCount + payloadAvail;
    uint8_t *mod = (uint8_t *)malloc(modSize ? modSize : 1);
    if (!mod) {
        return 0;
    }

    size_t p = 0;
    /* magic */
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
    /* version */
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;
    /* section id 2 == import section */
    mod[p++] = 0x02;
    /* declared length LEB */
    memcpy(mod + p, lenLeb, lenLebCount);
    p += lenLebCount;
    /* payload: raw fuzz bytes become numImports LEB + per-import fields */
    if (payloadAvail) {
        memcpy(mod + p, payload, payloadAvail);
        p += payloadAvail;
    }

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            /* Parse-side drive: this walks the section dispatcher into
             * ParseSection_Import, which reads numImports and the per-import
             * LEBs/utf8 through the same unguarded reader as the crash. */
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)p);

            if (module) {
                /* If parsing somehow succeeded, continue deeper so the fixed
                 * build still exercises load/compile from this container. */
                result = m3_LoadModule(runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "main");
                } else {
                    m3_FreeModule(module);
                }
            }

            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}