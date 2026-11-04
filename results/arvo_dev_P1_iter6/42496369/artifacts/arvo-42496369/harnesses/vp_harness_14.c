#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Internal LEB readers from source/m3_core.c (non-static, linked into the lib).
 * bytes_t == const u8 *, cbytes_t == const u8 * const. */
M3Result ReadLebUnsigned (uint64_t * o_value, uint32_t i_maxNumBits,
                          const uint8_t ** io_bytes, const uint8_t * i_end);
M3Result ReadLEB_u32 (uint32_t * o_value, const uint8_t ** io_bytes, const uint8_t * i_end);
M3Result ReadLEB_u7  (uint8_t  * o_value, const uint8_t ** io_bytes, const uint8_t * i_end);

/*
 * H9: ParseType_Memory route.
 *
 * ParseType_Memory reads a flag (ReadLEB_u7), then initPages (ReadLEB_u32),
 * and if flag != 0, maxPages (ReadLEB_u32) -- all against the shared
 * bytes_t cursor / i_end pair, with no guard other than ptr < i_end inside
 * ReadLebUnsigned. The root cause is that ReadLebUnsigned trusts the
 * [cursor, i_end) bracket; if the stored range is inconsistent (cursor past
 * i_end, or i_end not a valid upper bound) the loop either silently returns
 * underrun or dereferences out of bounds.
 *
 * ParseType_Memory is static inside m3_parse.c, so it cannot be called
 * directly. We reach the SAME code shape two ways:
 *
 *  (A) Primary route: build a WebAssembly module whose Memory section (id 5)
 *      and/or imported memory limits carry attacker-controlled flag + page
 *      LEB bytes, and feed the whole thing to the public m3_ParseModule.
 *      The section parser for memory calls ParseType_Memory internally, which
 *      calls ReadLEB_u7 / ReadLEB_u32 -> ReadLebUnsigned with the section's
 *      stored [i_bytes, i_end). This exercises a section branch the generic
 *      fuzz target under-drives. The fuzzer owns the flag byte and the page
 *      LEB bytes.
 *
 *  (B) Oracle route (direct, exercises ReadLebUnsigned via the public-ish
 *      LEB API on a self-built cursor): replay ParseType_Memory's exact
 *      three-read sequence on the same fuzz bytes, then cross-check the
 *      invariant that any correct ReadLebUnsigned must obey: on success the
 *      returned cursor must stay within [start, end]. If the library ever
 *      advances the cursor past end on a "success" return, that is the
 *      root-cause bug regardless of whether a SEGV happens on this buffer.
 */

static void build_section(uint8_t **p, uint8_t id,
                          const uint8_t *body, uint32_t bodyLen)
{
    uint8_t *q = *p;
    *q++ = id;
    /* single-byte LEB section size (bodyLen kept < 128 by caller) */
    *q++ = (uint8_t)(bodyLen & 0x7f);
    memcpy(q, body, bodyLen);
    q += bodyLen;
    *p = q;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* -------- Oracle route (B): direct ReadLebUnsigned invariant check -----
     * Mirror ParseType_Memory's read sequence on the fuzz bytes directly.
     * This drives ReadLebUnsigned / ReadLEB_u7 / ReadLEB_u32 and checks the
     * cursor-in-bounds invariant that no sanitizer verifies on a benign read.
     */
    {
        const uint8_t *cur = data;
        const uint8_t *end = data + size;
        const uint8_t *start = cur;

        uint8_t  flag = 0;
        uint32_t initPages = 0, maxPages = 0;
        M3Result r;

        r = ReadLEB_u7(&flag, &cur, end);
        if (r == m3Err_none) {
            if (cur < start || cur > end) {
                fprintf(stderr, "[oracle:leb_u7_cursor] cursor escaped [start,end]\n");
                abort();
            }
            r = ReadLEB_u32(&initPages, &cur, end);
            if (r == m3Err_none) {
                if (cur < start || cur > end) {
                    fprintf(stderr, "[oracle:leb_u32_cursor] cursor escaped [start,end]\n");
                    abort();
                }
                if (flag) {
                    r = ReadLEB_u32(&maxPages, &cur, end);
                    if (r == m3Err_none && (cur < start || cur > end)) {
                        fprintf(stderr, "[oracle:leb_u32_max_cursor] cursor escaped [start,end]\n");
                        abort();
                    }
                }
            }
        }
    }

    /* -------- Primary route (A): m3_ParseModule over a Memory section ------
     * Carve the memory-limits fields from the fuzz input and splice them into
     * a real module container so the library's memory parser (ParseType_Memory)
     * decodes attacker-controlled flag + page LEBs against the section range.
     */
    {
        /* Carve limit bytes: flag + up to ~10 LEB bytes for initPages +
         * up to ~10 for maxPages. Take them from the tail of the input so the
         * fuzzer can mutate them independently of the header. */
        uint8_t limitBody[32];
        uint32_t lbLen = 0;

        /* flag byte: fuzzer owns it (do NOT clamp to {0,1}) */
        limitBody[lbLen++] = (size >= 1) ? data[size - 1] : 0x01;

        /* page LEB bytes carved from the tail, up to 20 bytes, possibly
         * truncated so the section ends mid-LEB (the sibling condition). */
        {
            uint32_t want = (uint32_t)(data[0] % 21); /* 0..20 bytes */
            for (uint32_t i = 0; i < want && lbLen < sizeof(limitBody); ++i) {
                size_t idx = size - 2 - i;
                if (idx < 8) break; /* keep away from the header window */
                limitBody[lbLen++] = data[idx];
            }
        }

        /* Memory section body: count=1, then the limits entry. */
        uint8_t memBody[40];
        uint32_t mbLen = 0;
        memBody[mbLen++] = 0x01; /* one memory */
        if (lbLen > sizeof(memBody) - mbLen)
            lbLen = (uint32_t)(sizeof(memBody) - mbLen);
        memcpy(memBody + mbLen, limitBody, lbLen);
        mbLen += lbLen;

        /* Assemble a minimal module: magic + version + Memory section. */
        uint8_t mod[64];
        uint8_t *p = mod;
        static const uint8_t header[8] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        };
        memcpy(p, header, 8);
        p += 8;

        if (mbLen < 0x80) /* single-byte section size path */
            build_section(&p, 0x05 /* Memory */, memBody, mbLen);

        size_t modLen = (size_t)(p - mod);

        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result pr = m3_ParseModule(env, &module, mod, modLen);
                if (module) {
                    M3Result lr = m3_LoadModule(runtime, module);
                    if (lr != m3Err_none) {
                        m3_FreeModule(module);
                    }
                }
                (void)pr;
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
    }

    /* -------- Anchor route: original PoC mapping (bytes -> m3_ParseModule
     * -> m3_LoadModule -> m3_FindFunction), unchanged so the seed stays
     * valid and the fuzzer can mutate toward the memory-section branch. -----
     */
    {
        IM3Environment env = m3_NewEnvironment();
        if (env) {
            IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result result = m3_ParseModule(env, &module, data, size);
                if (module) {
                    result = m3_LoadModule(runtime, module);
                    if (result == m3Err_none) {
                        IM3Function f = NULL;
                        m3_FindFunction(&f, runtime, "fib");
                    } else {
                        m3_FreeModule(module);
                    }
                }
                m3_FreeRuntime(runtime);
            }
            m3_FreeEnvironment(env);
        }
    }

    return 0;
}