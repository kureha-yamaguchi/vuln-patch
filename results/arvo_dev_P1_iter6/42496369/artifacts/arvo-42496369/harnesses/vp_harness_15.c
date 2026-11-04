#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Parse a module from a byte buffer, then drive it deeper the way the
// reference harness does (LoadModule + FindFunction), so the recorded
// PoC still reaches its original crash site via the same byte->API map.
static void drive(const uint8_t *buf, size_t len)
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
                (void) m3_FindFunction (&f, runtime, "fib");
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

    /* ---- ANCHOR ----
     * Feed the raw fuzz bytes to m3_ParseModule exactly as the reference
     * harness does. This preserves the PoC's byte-to-API mapping so the
     * recorded crash (InitElements/ReadLebUnsigned path) still reproduces.
     */
    drive (data, size);

    /* ---- EXPLORE: H9 ParseType_Memory ----
     * Build a minimal module container that forces m3_ParseModule down the
     * Memory-section branch (section id 0x05), which calls ParseType_Memory.
     * ParseType_Memory reads: flag (u7), initPages (u32 LEB), and if flag!=0
     * a maxPages (u32 LEB) from the shared cursor against i_end with no bound
     * re-check beyond i_end. We carve the flag and the limit LEB bytes from
     * the fuzz input and give libFuzzer the whole range (no clamping), and we
     * deliberately make the max-pages LEB truncatable so the cursor can walk
     * to/past i_end.
     */
    {
        /* Fixed wasm header: magic + version. */
        static const uint8_t header[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };

        /* Use the tail of the fuzz input as the raw memory-section payload.
         * The payload is: [flag][initPages LEB...][maxPages LEB...]
         * All owned by the fuzzer. */
        size_t payload_len = size;            /* entire buffer as limits body */
        const uint8_t *payload = data;

        /* Section framing: id=0x05 (Memory), then a size LEB, then count=1,
         * then the limits body. We keep the declared section size honest-ish
         * but let the limits body itself be whatever the fuzzer produced, so
         * truncated LEBs leave the cursor inconsistent with i_end. */

        /* Cap the spliced body to keep per-input work small and the LEB count
         * single-byte so framing stays simple. */
        if (payload_len > 220) payload_len = 220;

        /* content after count byte = payload_len bytes */
        /* section payload = count(1) + payload_len */
        size_t sec_payload = 1 + payload_len;
        if (sec_payload > 0x7f) {
            /* keep section size LEB a single byte */
            payload_len = 0x7f - 1;
            sec_payload = 1 + payload_len;
        }

        size_t total = sizeof(header) + 1 /*sec id*/ + 1 /*sec size*/ +
                       sec_payload;

        uint8_t *mod = (uint8_t *) malloc (total);
        if (mod) {
            size_t p = 0;
            memcpy (mod + p, header, sizeof(header)); p += sizeof(header);
            mod[p++] = 0x05;                       /* Memory section id */
            mod[p++] = (uint8_t) sec_payload;      /* section size LEB (1 byte) */
            mod[p++] = 0x01;                        /* numMemories = 1 */
            if (payload_len)
                memcpy (mod + p, payload, payload_len);
            p += payload_len;

            drive (mod, p);
            free (mod);
        }
    }

    /* ---- EXPLORE (second route): Import(memory) ----
     * ParseType_Memory is also reached from import parsing with kind=memory
     * (0x02). Construct an Import section whose single import names a module
     * and field, with import kind = memory and a fuzzer-controlled limits
     * body (flag + truncated page LEBs). This reaches ParseType_Memory via a
     * distinct (import) branch than the plain Memory section above.
     */
    {
        static const uint8_t header[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };

        /* limits body carved from the fuzz tail */
        size_t lim_len = size;
        const uint8_t *lim = data;
        if (lim_len > 180) lim_len = 180;

        /* import entry:
         *   modNameLen(1)=1, modName(1)='m'
         *   fldNameLen(1)=1, fldName(1)='x'
         *   importKind(1)=0x02 (memory)
         *   limits body: lim_len bytes (fuzzer-owned)
         */
        size_t entry_len = 1 + 1 + 1 + 1 + 1 + lim_len;
        size_t sec_payload = 1 /*count*/ + entry_len;

        if (sec_payload > 0x7f) {
            /* shrink limits body to keep a single-byte section size LEB */
            if (entry_len > 0x7f - 1) {
                size_t over = entry_len - (0x7f - 1);
                if (over < lim_len) {
                    lim_len -= over;
                    entry_len = 1 + 1 + 1 + 1 + 1 + lim_len;
                    sec_payload = 1 + entry_len;
                }
            }
        }

        if (sec_payload <= 0x7f) {
            size_t total = sizeof(header) + 1 /*sec id*/ + 1 /*sec size*/ +
                           sec_payload;
            uint8_t *mod = (uint8_t *) malloc (total);
            if (mod) {
                size_t p = 0;
                memcpy (mod + p, header, sizeof(header)); p += sizeof(header);
                mod[p++] = 0x02;                   /* Import section id */
                mod[p++] = (uint8_t) sec_payload;  /* section size LEB */
                mod[p++] = 0x01;                   /* numImports = 1 */
                mod[p++] = 0x01;                   /* module name len */
                mod[p++] = 'm';                    /* module name */
                mod[p++] = 0x01;                   /* field name len */
                mod[p++] = 'x';                    /* field name */
                mod[p++] = 0x02;                   /* import kind = memory */
                if (lim_len)
                    memcpy (mod + p, lim, lim_len);
                p += lim_len;

                drive (mod, p);
                free (mod);
            }
        }
    }

    return 0;
}