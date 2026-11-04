#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/* Run the full reference pipeline on a buffer, exactly as the reference
 * harness does (preserves the PoC byte-to-API mapping). */
static void run_pipeline(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, buf, len);
        if (module) {
            result = m3_LoadModule (runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                result = m3_FindFunction (&f, runtime, "fib");
                (void) f;
            } else {
                m3_FreeModule (module);
            }
        }
        m3_FreeRuntime (runtime);
    }
    m3_FreeEnvironment (env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* ------------------------------------------------------------------
     * ROUTE 1 (NEW): drive the fuzz bytes through ParseSection_Import by
     * building a module container whose first section is an import
     * section (id 2) with a fuzzer-controlled declared length and
     * numImports count. This reaches:
     *   m3_ParseModule -> ParseSection_Import -> ReadLEB_u32 -> ReadLebUnsigned
     * with the i_bytes/i_end window driven straight from the payload, so
     * a short section vs. a large numImports walks the unguarded reader.
     * We do this FIRST so that on the fixed build (where the known crash
     * is gone) the fuzzer still explores this import-parse route.
     * ------------------------------------------------------------------ */
    {
        /* magic + version */
        static const uint8_t header[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };

        /* The import-section payload is the entire fuzz input: the first
         * bytes of the payload are read as numImports (LEB), then the
         * per-import module/field utf8 lengths, kind byte and typeIndex /
         * global LEBs - all carved by the library from these same bytes.
         *
         * We deliberately let the DECLARED section length disagree with
         * the real payload length so the i_end window can fall at or
         * before where numImports' iteration tries to read: this is the
         * H5 violation - a short import section reaching ReadLebUnsigned
         * with the pointer at or past i_end. The first fuzz byte chooses
         * how much the declared length is shrunk. */

        size_t payload_len = size;                 /* raw import payload */
        uint8_t shrink = data[0];                  /* fuzzer owns this  */

        /* declared length: let the fuzzer drive it independently of the
         * real payload size (can be larger, equal, or much smaller). */
        uint32_t declared = (uint32_t) payload_len;
        if (shrink & 0x01) {
            /* make the declared length larger than what we actually
             * supply (truncated section -> reader walks past end) */
            declared = (uint32_t) payload_len + (uint32_t)(shrink) + 4u;
        } else if (payload_len > 2) {
            /* make the declared length shorter than payload */
            declared = (uint32_t)(payload_len - (size_t)(shrink % payload_len));
        }

        /* encode declared as unsigned LEB128 (up to 5 bytes) */
        uint8_t leb[5];
        size_t leb_n = 0;
        {
            uint32_t v = declared;
            do {
                uint8_t b = (uint8_t)(v & 0x7f);
                v >>= 7;
                if (v) b |= 0x80;
                leb[leb_n++] = b;
            } while (v && leb_n < 5);
        }

        /* total = header + section id(1) + leb(len) + payload */
        size_t total = sizeof(header) + 1 + leb_n + payload_len;
        uint8_t *mod = (uint8_t *) malloc (total);
        if (mod) {
            size_t off = 0;
            memcpy (mod + off, header, sizeof(header));
            off += sizeof(header);
            mod[off++] = 0x02;                       /* import section id */
            memcpy (mod + off, leb, leb_n);
            off += leb_n;
            memcpy (mod + off, data, payload_len);   /* fuzzer owns body */
            off += payload_len;

            run_pipeline (mod, total);

            free (mod);
        }
    }

    /* ------------------------------------------------------------------
     * ROUTE 2 (ANCHOR): feed the raw (data, size) to the API exactly as
     * the reference harness does. This keeps the recorded PoC a valid
     * seed that still reaches the element-section / compile path and the
     * known InitElements -> ReadLEB_u32 crash site unchanged.
     * ------------------------------------------------------------------ */
    run_pipeline (data, size);

    return 0;
}