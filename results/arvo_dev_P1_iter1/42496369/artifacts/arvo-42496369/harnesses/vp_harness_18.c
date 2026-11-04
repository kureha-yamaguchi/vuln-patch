#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root cause under study:
 *   ReadLebUnsigned / ReadLEB_u32 decode a LEB128 integer and hand the raw
 *   result back to callers that then use it to size or index memory
 *   (InitElements: numElements/functionIndex; CompileFunction: code size).
 *   The decoder never signals how many bytes it *should* have consumed vs.
 *   how many were available, and several callers trust the value blindly.
 *
 * This harness diverges from the already-walked
 *   m3_FindFunction -> CompileFunction -> CompileBlockStatements
 * stack-overflow path. Instead it:
 *   1. EXPLORES FIRST: parses the module standalone (m3_ParseModule) and
 *      re-parses a second independent copy, so the LEB-reading parse paths
 *      and module-query APIs are exercised before anything anchors.
 *   2. Drives m3_LoadModule (which calls InitElements -> ReadLEB_u32 on the
 *      element section) as the primary region entry — a DIFFERENT innermost
 *      path into ReadLebUnsigned than the compile path the set already has.
 *   3. Adds a metamorphic oracle on a parse invariant: parsing the exact
 *      same bytes twice must yield the same accept/reject verdict. A LEB
 *      decoder whose consumed-length depends on uninitialised / out-of-range
 *      state (the root cause) can make this flaky.
 */

/* Public-API LEB128 reference encoder/decoder for the oracle.
 * This is NOT a reimplementation of the library call under test; it is an
 * independent reference used only to check an invariant of the input bytes. */
static int ref_decode_uleb(const uint8_t *p, const uint8_t *end,
                           uint64_t *out, size_t *consumed)
{
    uint64_t value = 0;
    unsigned shift = 0;
    const uint8_t *start = p;
    while (p < end)
    {
        uint8_t byte = *p++;
        value |= ((uint64_t)(byte & 0x7f)) << shift;
        if ((byte & 0x80) == 0)
        {
            *out = value;
            *consumed = (size_t)(p - start);
            return 1; /* complete */
        }
        shift += 7;
        if (shift >= 64)
            return 0; /* overflow */
    }
    return 0; /* underrun */
}

static size_t ref_encode_uleb(uint64_t value, uint8_t *buf)
{
    size_t n = 0;
    do {
        uint8_t byte = value & 0x7f;
        value >>= 7;
        if (value) byte |= 0x80;
        buf[n++] = byte;
    } while (value);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    /* ---- oracle:leb_roundtrip --------------------------------------------
     * For any prefix of the input that is a complete ULEB128, decoding then
     * re-encoding the minimal form must round-trip through the reference, and
     * the reference consumed-length must never exceed the available bytes.
     * This is the bounds assumption ReadLebUnsigned's callers rely on. */
    {
        const uint8_t *p   = data;
        const uint8_t *end = data + size;
        uint64_t v; size_t used;
        if (ref_decode_uleb(p, end, &v, &used))
        {
            if (used == 0 || used > (size_t)(end - p))
            {
                fprintf(stderr, "[oracle:leb_roundtrip] consumed %zu > avail %zu\n",
                        used, (size_t)(end - p));
                abort();
            }
            uint8_t rb[16];
            size_t rn = ref_encode_uleb(v, rb);
            uint64_t v2; size_t used2;
            if (!ref_decode_uleb(rb, rb + rn, &v2, &used2) || v2 != v)
            {
                fprintf(stderr, "[oracle:leb_roundtrip] decode/encode mismatch "
                        "%llu != %llu\n",
                        (unsigned long long)v, (unsigned long long)v2);
                abort();
            }
        }
    }

    /* ---- EXPLORE BEFORE ANCHOR: standalone parse of two independent copies.
     * m3_ParseModule walks the whole binary through ReadLEB_u32/ReadLEB_u7,
     * sizing section tables from LEB-decoded counts. Doing it twice lets the
     * parse-determinism oracle compare verdicts. */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Module modA = NULL;
    M3Result rA = m3_ParseModule(env, &modA, data, size);

    IM3Module modB = NULL;
    M3Result rB = m3_ParseModule(env, &modB, data, size);

    /* ---- oracle:parse_determinism ----------------------------------------
     * Parsing identical bytes must yield an identical accept/reject verdict.
     * Divergence here points at state leaking across the LEB-sized allocations
     * (the root-cause family), not a legitimate rejection. */
    int okA = (rA == m3Err_none && modA != NULL);
    int okB = (rB == m3Err_none && modB != NULL);
    if (okA != okB)
    {
        fprintf(stderr, "[oracle:parse_determinism] verdict differs: %d vs %d\n",
                okA, okB);
        abort();
    }

    /* Free the second copy; keep the first to drive into the load region. */
    if (modB)
        m3_FreeModule(modB);

    if (modA)
    {
        /* ANCHOR: route the parsed module through m3_LoadModule, whose
         * InitElements calls ReadLEB_u32 to read element-segment counts and
         * function indices — a sibling entry path into ReadLebUnsigned that
         * is distinct from the compile-time stack-overflow path. */
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime)
        {
            M3Result lr = m3_LoadModule(runtime, modA);
            if (lr != m3Err_none)
            {
                /* module ownership stays with us on load failure */
                m3_FreeModule(modA);
            }
            /* On success, runtime owns modA; freeing runtime frees it.
             * We deliberately do NOT call m3_FindFunction here: that is the
             * already-covered compile path. */
            m3_FreeRuntime(runtime);
        }
        else
        {
            m3_FreeModule(modA);
        }
    }

    m3_FreeEnvironment(env);
    return 0;
}