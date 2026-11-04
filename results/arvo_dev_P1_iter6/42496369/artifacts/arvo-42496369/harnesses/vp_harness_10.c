#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Internal LEB decoder from source/m3_core.c (non-static, linked into the library). */
M3Result ReadLebUnsigned (uint64_t * o_value, uint32_t i_maxNumBits,
                          const uint8_t ** io_bytes, const uint8_t * const i_end);

static size_t put_leb_u32 (uint8_t * out, uint32_t v, int pad5)
{
    size_t n = 0;
    if (pad5) {
        for (int i = 0; i < 5; ++i) {
            uint8_t b = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (i < 4) b |= 0x80;
            out[n++] = b;
        }
        return n;
    }
    do {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

static uint32_t rd32 (const uint8_t * p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Directly probe the LEB decoder with a bounded window carved from the input. */
static void probe_leb (const uint8_t * data, size_t size)
{
    if (size < 2) return;
    uint32_t bits = 1 + (data[0] % 64);
    size_t off = data[1] % size;
    const uint8_t * start = data + off;
    const uint8_t * end = data + size;
    const uint8_t * cur = start;
    uint64_t value = 0;
    M3Result r = ReadLebUnsigned (&value, bits, &cur, end);
    (void) r;
    if (cur < start || cur > end) {
        fprintf (stderr, "[oracle:leb-cursor] cursor left [start,end] window\n");
        abort ();
    }
}

/* H7: synthesize a module whose Type section carries fuzz-chosen arg/ret counts. */
static void probe_type_section (const uint8_t * data, size_t size)
{
    if (size < 9) return;
    uint8_t ctl = data[0];
    const uint8_t * p = data + 1;
    const uint8_t * pend = data + size;

    size_t cap = 64 + size * 2;
    uint8_t * body = (uint8_t *) malloc (cap);
    if (!body) return;
    size_t bl = 0;

    uint32_t numTypes = 1 + (ctl & 3);
    bl += put_leb_u32 (body + bl, numTypes, 0);
    for (uint32_t t = 0; t < numTypes; ++t) {
        if (pend - p < 8) break;
        uint32_t numArgs = rd32 (p); p += 4;
        uint32_t numRets = rd32 (p); p += 4;
        body[bl++] = 0x60;
        bl += put_leb_u32 (body + bl, numArgs, (ctl >> 2) & 1);
        size_t avail = (size_t)(pend - p);
        size_t na = numArgs < avail ? numArgs : avail;
        if (na > 32) na = 32;
        memcpy (body + bl, p, na); bl += na; p += na;
        bl += put_leb_u32 (body + bl, numRets, (ctl >> 3) & 1);
        avail = (size_t)(pend - p);
        size_t nr = numRets < avail ? numRets : avail;
        if (nr > 32) nr = 32;
        memcpy (body + bl, p, nr); bl += nr; p += nr;
    }

    uint32_t secLen = (uint32_t) bl;
    if (ctl & 0x80) {
        uint32_t cut = (ctl >> 4) & 0x7;
        secLen = cut < secLen ? secLen - cut : 0;
    }

    size_t mcap = 8 + 1 + 5 + bl;
    uint8_t * mod = (uint8_t *) malloc (mcap);
    if (!mod) { free (body); return; }
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    memcpy (mod, hdr, 8);
    size_t ml = 8;
    mod[ml++] = 0x01;
    ml += put_leb_u32 (mod + ml, secLen, 0);
    size_t copy = secLen < bl ? secLen : bl;
    if (ctl & 0x40) copy = bl; /* trailing bytes beyond declared section */
    memcpy (mod + ml, body, copy);
    ml += copy;
    free (body);

    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Module module = NULL;
        M3Result r = m3_ParseModule (env, &module, mod, (uint32_t) ml);
        (void) r;
        if (module) m3_FreeModule (module);
        m3_FreeEnvironment (env);
    }
    free (mod);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    M3Result result = m3Err_none;

    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* New route: direct bounded probe of the LEB decoder (cannot read OOB). */
    probe_leb (data, size);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            result = m3_ParseModule (env, &module, data, size);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == 0) {
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    /* H7 exploration: Type section with fuzz-owned numArgs/numRets. */
    probe_type_section (data, size);

    return 0;
}