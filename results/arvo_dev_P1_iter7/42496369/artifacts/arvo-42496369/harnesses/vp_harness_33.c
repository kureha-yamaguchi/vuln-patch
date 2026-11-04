#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* Parse-only driver: keeps the PoC's bytes->API mapping (m3_ParseModule)
   and never reaches m3_LoadModule, avoiding the unrelated InitDataSegments
   / op_Const64 stack-overflow path. */
static void parse_only(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment();
    if (!env) return;

    IM3Module module = NULL;
    (void) m3_ParseModule(env, &module, buf, len);

    /* If parse succeeded the environment now owns the module; free it. */
    if (module)
        m3_FreeModule(module);

    m3_FreeEnvironment(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* ---- Anchor: feed the PoC bytes to the API exactly like the
       reference harness, so the seeded PoC still exercises the real
       parse path (ParseSection_* -> ReadLEB_u32 -> ReadLebUnsigned).
       Parse-only, so we don't wander into the unrelated load-time crash. */
    parse_only(data, size);

    /* ---- Exploration (H5): build an import-section container in the
       harness and splice fuzz bytes into numImports / kind / the
       embedded per-import LEBs, so the fuzzer starts inside the import
       dialect. The declared section length is deliberately small
       relative to numImports, so the per-import sub-reads can walk the
       i_bytes/i_end window supplied by the section dispatcher. We do NOT
       clamp numImports or the LEB values to "safe" ranges. */
    {
        /* Carve controlling fields from the fuzz input. */
        const uint8_t *p = data;
        size_t n = size;

        /* payload = the fuzz bytes that become the import-section body. */
        const uint8_t *payload = p;
        size_t payload_len = n;

        /* Cap the spliced payload so per-input work stays small/fast. */
        if (payload_len > 4096)
            payload_len = 4096;

        /* Build: magic(4) + version(4) + Type section (so imports can
           reference typeIndex 0) + Import section (id 2). The import
           section's declared LEB length is taken small from a fuzz byte,
           independent of how many import bytes actually follow. */

        /* module buffer */
        size_t cap = 64 + payload_len;
        uint8_t *mod = (uint8_t *) malloc(cap);
        if (mod) {
            size_t o = 0;

            /* magic + version */
            static const uint8_t header[8] =
                { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
            memcpy(mod + o, header, 8); o += 8;

            /* Type section (id 1): one type "() -> ()" so function
               imports with typeIndex 0 resolve. */
            mod[o++] = 0x01;        /* section id: type */
            mod[o++] = 0x04;        /* section length */
            mod[o++] = 0x01;        /* count: 1 type */
            mod[o++] = 0x60;        /* func */
            mod[o++] = 0x00;        /* 0 params */
            mod[o++] = 0x00;        /* 0 results */

            /* Import section (id 2). The declared length is a short,
               fuzzer-controlled value, intentionally inconsistent with
               the amount of data we actually append -> the dispatcher
               hands ParseSection_Import a window (i_bytes,i_end) that may
               end before the per-import LEB reads complete. */
            mod[o++] = 0x02;        /* section id: import */

            /* declared section length: fuzz-controlled (take low byte of
               first payload byte, OR a small nonzero fallback). */
            uint8_t declared_len = payload_len ? payload[0] : 0x7f;
            mod[o++] = declared_len;

            /* Section body begins here. First bytes form numImports LEB
               and then import entries; we splice the raw fuzz payload so
               the fuzzer owns numImports, the utf8 lengths, the kind
               byte, and the typeIndex / global-type LEBs. */
            size_t body_space = cap - o;
            size_t copy = payload_len;
            if (copy > body_space)
                copy = body_space;
            memcpy(mod + o, payload, copy);
            o += copy;

            parse_only(mod, o);

            free(mod);
        }
    }

    return 0;
}