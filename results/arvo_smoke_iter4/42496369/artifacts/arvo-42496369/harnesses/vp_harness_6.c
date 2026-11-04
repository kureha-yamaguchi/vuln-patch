#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"
#include "m3_core.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H6: ReadLEB_u7 / ReadLebUnsigned at parse time.
 *
 * Route 1 (new): walk the section headers ourselves with the library's own
 *   ReadLEB_u7 / ReadLEB_u32 readers (same pointer/end contract as the
 *   crashing ReadLebUnsigned) and check the reader invariant: the returned
 *   pointer never moves past i_end.
 * Route 2 (new): build a wasm container in the harness (magic + version +
 *   fuzz-chosen section id + fuzz-chosen section length LEB + fuzz payload),
 *   so the declared section length can run past the end of the file. Feed it
 *   to m3_ParseModule and m3_LoadModule.
 * Route 3 (anchor): the reference harness mapping on the raw bytes.
 */

static const uint8_t kHdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };

/* Walk section headers. Returns 1 if a section's declared length runs past
 * the end of the buffer before any reader error occurred. */
static int walk_sections(const uint8_t *buf, size_t len)
{
    if (len < 8) return 0;
    bytes_t pos = (bytes_t)(buf + 8);
    cbytes_t end = (cbytes_t)(buf + len);
    int iter = 0;

    while (pos < end && iter++ < 64)
    {
        u8 id = 0;
        bytes_t before = pos;
        M3Result r = ReadLEB_u7 (&id, &pos, end);
        if (pos > end || pos < before) {
            fprintf(stderr, "[oracle:leb_u7_past_end] ReadLEB_u7 moved pointer outside [start,end]\n");
            abort();
        }
        if (r) return 0;

        u32 slen = 0;
        before = pos;
        r = ReadLEB_u32 (&slen, &pos, end);
        if (pos > end || pos < before) {
            fprintf(stderr, "[oracle:leb_u32_past_end] ReadLEB_u32 moved pointer outside [start,end]\n");
            abort();
        }
        if (r) return 0;

        if ((size_t)slen > (size_t)(end - pos))
            return 1;
        pos += slen;
    }
    return 0;
}

static void parse_and_load(IM3Environment env, const uint8_t *buf, size_t len, int overlong)
{
    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, (uint32_t) len);

    if (overlong && result == m3Err_none && module) {
        fprintf(stderr, "[oracle:section_overrun_accepted] m3_ParseModule accepted a section whose length runs past the end\n");
        abort();
    }

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result != m3Err_none) {
            m3_FreeModule (module);
        }
    }
    m3_FreeRuntime (runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    /* ---- Route 2: harness-built container with a fuzz-owned section header ---- */
    {
        u8 sectionId = data[0];
        uint32_t declLen = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                           ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
        /* Bias towards small-but-overlong lengths half of the time. */
        if (data[5] & 1) declLen &= 0x3ff;
        const uint8_t *payload = data + 6;
        size_t plen = size - 6;

        size_t cap = 8 + 1 + 5 + plen;
        uint8_t *buf = (uint8_t *) malloc (cap);
        if (buf) {
            size_t n = 0;
            memcpy (buf, kHdr, 8); n = 8;
            buf[n++] = sectionId;
            uint32_t v = declLen;
            do {
                uint8_t b = v & 0x7f;
                v >>= 7;
                if (v) b |= 0x80;
                buf[n++] = b;
            } while (v);
            memcpy (buf + n, payload, plen); n += plen;

            int overlong = walk_sections (buf, n);
            parse_and_load (env, buf, n, overlong);
            free (buf);
        }
    }

    /* ---- Route 1: walk raw input sections with the library LEB readers ---- */
    int rawOverlong = 0;
    if (memcmp (data, kHdr, 4) == 0)
        rawOverlong = walk_sections (data, size);

    /* ---- Route 3: anchor, same mapping as the reference harness ---- */
    {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, data, (uint32_t) size);
            if (rawOverlong && result == m3Err_none && module) {
                fprintf(stderr, "[oracle:section_overrun_accepted_raw] m3_ParseModule accepted an overlong section\n");
                abort();
            }
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == m3Err_none) {
                    IM3Function f = NULL;
                    result = m3_FindFunction (&f, runtime, "fib");
                    (void) f;
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
    }

    m3_FreeEnvironment (env);
    return 0;
}