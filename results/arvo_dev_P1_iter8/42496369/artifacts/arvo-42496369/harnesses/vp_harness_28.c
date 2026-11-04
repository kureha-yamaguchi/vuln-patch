#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* m3_InjectFunction is a public extension entry declared in wasm3.h in builds
   with extensions; declare it weakly-safe only if available. We avoid guessing
   an undeclared symbol and instead drive ParseSection_Type via m3_ParseModule
   on a harness-built Type-section module, plus anchor the PoC verbatim. */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* ---- ANCHOR: feed the PoC bytes to the API exactly as the reference
       harness does. This is what makes the seeded PoC reach ReadLEB_u32 /
       ParseSection_Type inside m3_ParseModule. We deliberately DO NOT call
       m3_LoadModule here, to steer away from the unrelated
       InitDataSegments/op_Const64 crash path. ---- */
    {
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Module module = NULL;
            /* Exact byte-to-API mapping from the reference harness. */
            m3_ParseModule(env, &module, data, size);
            if (module) {
                m3_FreeModule(module);
            }
            m3_FreeEnvironment(env);
        }
    }

    /* ---- NEW ROUTE (H2: ParseSection_Type): build a wasm container in the
       harness whose Type section (id 0x01) has numTypes / form / numArgs /
       numRets carved directly from the fuzz bytes, so ReadLEB_u32 / ReadLEB_i7
       in ParseSection_Type run over a deliberately truncated / mis-sized span.
       We give the fuzzer the whole range for these fields (no clamping) so the
       span-vs-count mismatch is explored. We only PARSE this module (never
       load it), keeping execution out of the data-segment / element / exec
       subsystem that produced the unrelated crashes. ---- */
    {
        /* carve controlling fields from the tail of the input so mutations of
           the PoC vary them without disturbing the anchored parse above */
        const uint8_t *p = data;
        size_t n = size;

        /* fuzzer-owned field bytes */
        uint8_t decl_size   = p[0];          /* declared section size (LEB, 1 byte) */
        uint8_t num_types   = p[1];          /* numTypes (LEB, 1 byte) */
        uint8_t form_byte   = p[2];          /* form (should be 0x60 == -32) */
        uint8_t num_args    = p[3];          /* numArgs */
        uint8_t num_rets    = p[4];          /* numRets */

        /* payload bytes for arg/ret types taken from remaining input */
        const uint8_t *payload = p + 5;
        size_t payload_len = (n > 5) ? (n - 5) : 0;
        if (payload_len > 64) payload_len = 64;  /* keep per-input work small */

        /* Build: magic(4) version(4) | section_id(1) section_size(1)
                  numTypes(1) [ form(1) numArgs(1) argtypes... numRets(1) ] */
        size_t cap = 8 + 2 + 3 + payload_len + 2 + 1;
        uint8_t *mod = (uint8_t *)malloc(cap);
        if (mod) {
            size_t off = 0;

            /* fixed magic + version */
            mod[off++] = 0x00; mod[off++] = 0x61; mod[off++] = 0x73; mod[off++] = 0x6d;
            mod[off++] = 0x01; mod[off++] = 0x00; mod[off++] = 0x00; mod[off++] = 0x00;

            /* Type section header */
            mod[off++] = 0x01;        /* section id = Type */
            mod[off++] = decl_size;   /* fuzzer-owned declared size (may mismatch) */

            /* section body begins here */
            mod[off++] = num_types;   /* numTypes, unclamped */
            mod[off++] = form_byte;   /* form byte */
            mod[off++] = num_args;    /* numArgs, unclamped */

            /* arg type bytes from payload (may be short relative to num_args,
               so ReadLEB_i7 walks toward i_end over a possibly-truncated span) */
            if (payload_len) {
                memcpy(mod + off, payload, payload_len);
                off += payload_len;
            }

            mod[off++] = num_rets;    /* numRets, unclamped */
            mod[off++] = 0x00;        /* trailing byte (short on purpose) */

            IM3Environment env2 = m3_NewEnvironment();
            if (env2) {
                IM3Module module2 = NULL;
                /* Only parse: drives ParseSection_Type with a span whose
                   declared counts can exceed the actual bytes. */
                m3_ParseModule(env2, &module2, mod, off);
                if (module2) {
                    m3_FreeModule(module2);
                }
                m3_FreeEnvironment(env2);
            }

            free(mod);
        }
    }

    (void)g_init;
    return 0;
}