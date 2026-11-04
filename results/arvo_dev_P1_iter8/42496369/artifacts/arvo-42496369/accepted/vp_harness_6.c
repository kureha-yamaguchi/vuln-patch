#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H3: Read_utf8 sibling of the ReadLebUnsigned root cause.
 *
 * ANCHOR: feed the raw (data, size) to m3_ParseModule exactly as the reference
 * harness does, then (on success) carry the same bytes deeper via m3_LoadModule
 * and m3_FindFunction to reproduce / generalise the recorded element-section
 * crash path.
 *
 * EXPLORE: as a NEW ROUTE, splice the same fuzz bytes into an Export-section
 * container (section id 0x07) whose single entry carries a name whose LEB
 * length is present but whose name bytes are truncated, then parse THAT module.
 * This drives m3_ParseModule -> Read_utf8 -> ReadLEB_u32 -> ReadLebUnsigned
 * over a span the fuzzer controls, exercising the same unvalidated-span
 * assumption at a different parser site.
 */

static void run_module(IM3Environment env, const uint8_t *buf, size_t len)
{
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, len);
    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            IM3Function f = NULL;
            m3_FindFunction (&f, runtime, "fib");
            /* module now owned by runtime */
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
}

/* Encode an unsigned LEB128 value into out, return number of bytes. */
static size_t enc_leb(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) {
        return 0;
    }

    /* ---- ANCHOR: exact reference byte-to-API mapping ---- */
    run_module (env, data, size);

    /* ---- EXPLORE: Export-section container built from the fuzz bytes ---- */
    /*
     * Layout:
     *   magic + version (8 bytes)
     *   section id 0x07 (export), section size LEB
     *     count = 1
     *     export[0]:
     *        name length LEB   <- carved from fuzz bytes
     *        name bytes        <- carved from fuzz bytes (deliberately may be truncated)
     *        export kind byte
     *        export index LEB
     */
    {
        static const uint8_t hdr[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };

        /* Fuzzer owns the declared name length. Pull from first bytes. */
        uint32_t name_len = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8);

        /* The actual name payload is the remainder of the fuzz input. */
        const uint8_t *name_bytes = data + 2;
        size_t name_avail = size - 2;

        /* Build the section body first so we can compute its size. */
        uint8_t body[64];
        size_t bi = 0;

        bi += enc_leb (body + bi, 1);           /* count = 1 */
        bi += enc_leb (body + bi, name_len);    /* declared name length (fuzzed) */

        /* Append whatever name bytes are available, but intentionally allow the
         * declared name_len to exceed what we actually place -> truncated name,
         * so Read_utf8 forms end = ptr + utf8Length and/or the LEB reads walk
         * the span.  We do NOT clamp name_len to the available bytes. */
        size_t copy = name_avail;
        if (copy > 16) copy = 16; /* keep container small/fast */
        for (size_t i = 0; i < copy; ++i)
            body[bi++] = name_bytes[i];

        body[bi++] = 0x00;                      /* export kind: func */
        bi += enc_leb (body + bi, 0);           /* export index 0 */

        /* Assemble full module. */
        uint8_t mod[128];
        size_t mi = 0;
        for (size_t i = 0; i < 8; ++i) mod[mi++] = hdr[i];

        mod[mi++] = 0x07;                        /* section id: export */
        mi += enc_leb (mod + mi, (uint32_t)bi);  /* section size */
        for (size_t i = 0; i < bi; ++i) mod[mi++] = body[i];

        run_module (env, mod, mi);
    }

    m3_FreeEnvironment (env);
    return 0;
}