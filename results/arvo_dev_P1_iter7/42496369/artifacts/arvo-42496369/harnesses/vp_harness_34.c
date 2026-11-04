//
// H5: ParseSection_Import route into ReadLEB_u32 / ReadLebUnsigned.
//
// Anchor: feed (data, size) to m3_ParseModule exactly as the reference
// harness does, then drive m3_FindFunction -> CompileFunction (the PoC
// path). Exploration: build a second module whose import section (id 2)
// declares more imports than its payload contains, so ParseSection_Import
// reads LEBs (numImports, typeIndex, global LEBs) from a window that runs
// out before the declared count is satisfied -- the same unguarded
// io_bytes/i_end assumption inside ReadLebUnsigned, reached from the parse
// side rather than the compile side.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

// Run the reference-harness path verbatim on a given buffer.
static void run_reference_path(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, buf, len);
        if (module) {
            // NOTE: deliberately do NOT LoadModule here for the exploration
            // container (that path runs InitDataSegments/EvaluateExpression,
            // which hits an unrelated op_Const64 overflow). For the anchor
            // buffer we still want the full reference behaviour, so the
            // caller handles load+find separately. Here we just free.
            (void) result;
            m3_FreeModule (module);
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

    /* ---------- ANCHOR: reference byte-to-API mapping, verbatim ---------- */
    /* This reproduces the PoC crash on the vulnerable build: parse, load,
       then FindFunction -> CompileFunction -> ... -> ReadLebUnsigned.      */
    {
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
                        m3_FindFunction (&f, runtime, "fib");
                    } else {
                        m3_FreeModule (module);
                    }
                }
                m3_FreeRuntime (runtime);
            }
            m3_FreeEnvironment (env);
        }
    }

    /* ---------- EXPLORATION: H5 ParseSection_Import ---------- */
    /* Build a module container around the fuzz bytes whose import section
       declares many imports but carries a short payload, driving
       ParseSection_Import's per-import LEB/utf8 reads toward i_end.
       The declared section length, numImports and the import field bytes
       are taken straight from the fuzz input (not clamped to safe values),
       so libFuzzer's mutations of the PoC explore the import-parse window. */
    {
        /* Carve controlling fields from the fuzz bytes. */
        /* Use tail bytes as the import payload so they stay orthogonal to
           the magic/version prefix the PoC owns. */
        size_t payload_off = 0;
        size_t payload_len = size;            /* whole input as payload pool */

        /* numImports: let the fuzzer own it fully (first byte, raw). */
        uint8_t numImports_byte = data[0];

        /* Section payload: declared length deliberately may exceed what we
           actually emit, and the embedded import entries are fuzz bytes. */
        const uint8_t *entry = data + payload_off;
        size_t entry_len = payload_len;
        if (entry_len > 90) entry_len = 90;   /* keep container small/fast */

        /* Assemble: magic + version + type section (minimal) + import. */
        uint8_t *mod = (uint8_t *) malloc (8 + 8 + 4 + entry_len + 8);
        if (mod) {
            size_t p = 0;

            /* wasm magic + version */
            mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
            mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

            /* type section (id 1): one empty func type () -> () so a func
               import referencing type index 0 is well-formed up front. */
            mod[p++] = 0x01;           /* section id: Type */
            mod[p++] = 0x04;           /* section len */
            mod[p++] = 0x01;           /* count = 1 */
            mod[p++] = 0x60;           /* func type */
            mod[p++] = 0x00;           /* 0 params */
            mod[p++] = 0x00;           /* 0 results */

            /* import section (id 2). Declared length intentionally derived
               from the fuzz input so it can be short relative to content;
               the dispatcher clips the window to the smaller of declared
               length and remaining bytes, so ReadLEB_u32 inside
               ParseSection_Import sees i_bytes approaching i_end. */
            mod[p++] = 0x02;           /* section id: Import */

            /* declared section length: fuzz-controlled (raw), capped to a
               single-byte LEB so the section parser is forced to honour a
               possibly-too-small window over the entries that follow. */
            uint8_t decl_len = (uint8_t)(data[size > 1 ? 1 : 0] & 0x7f);
            mod[p++] = decl_len;

            /* numImports (fuzz-controlled, raw single-byte LEB) */
            mod[p++] = numImports_byte & 0x7f;

            /* import entries: raw fuzz bytes -> module/field utf8 lengths,
               kind byte, typeIndex / global LEBs all come from here. */
            if (entry_len) {
                memcpy (mod + p, entry, entry_len);
                p += entry_len;
            }

            run_reference_path (mod, p);

            free (mod);
        }
    }

    return 0;
}