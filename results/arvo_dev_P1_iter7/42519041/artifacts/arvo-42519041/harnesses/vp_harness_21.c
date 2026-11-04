#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/*
 * H8 harness: bit_read_BE route.
 *
 * Route: dwg_read_file -> dwg_decode -> decode_R13_R2000 -> entity decode
 *        (R2000+ extrusion BE field) -> bit_read_BE -> bit_read_B
 *
 * New route into the region:
 *   - uses dwg_read_file (file-based public entry point) instead of the
 *     reference harness's in-memory dwg_decode, so the whole dwg_read_file ->
 *     dwg_decode path (including its own init/cleanup) is exercised.
 *   - after a successful decode we additionally call dwg_bmp (not yet
 *     exercised) on the decoded struct, driving the same parsed state through
 *     a sibling public API that walks the decoded header/thumbnail.
 *
 * Anchor: we emit an 'AC1015' (R_2000) container header so the library takes
 * the decode_R13_R2000 branch, then splice the fuzz bytes into the body where
 * the section locator records, header vars and (ultimately) the entity bits
 * live. The fuzzer owns everything after the fixed magic prefix, so it can
 * drive the extrusion-flag bit reads off the end of the buffer.
 */

/* R_2000 version magic that selects decode_R13_R2000. */
static const char MAGIC[6] = { 'A', 'C', '1', '0', '1', '5' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails if dat->size < 58; require a little more so the
       header/locator region is present and the fuzzer has entity bytes. */
    if (size < 64)
        return 0;

    /* Build an R_2000 container in-harness: fixed 6-byte magic + the fuzz
       payload spliced in as the body. We keep the mapping byte-for-byte so
       the recorded PoC (which already starts with AC1015...) remains a valid
       seed: we only overwrite the first 6 bytes with the canonical magic and
       leave the rest of the bytes exactly as the fuzzer provides them. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, data, total);
    /* Force the version magic so we always enter decode_R13_R2000, letting the
       fuzzer concentrate mutation budget on the body / entity bits. */
    memcpy(buf, MAGIC, sizeof(MAGIC));

    /* dwg_read_file wants a path. Write to a temp file so we exercise the
       file-based public entry point (a route the reference harness does not
       take). */
    static char tmpl[] = "/tmp/llvmfuzz_h8_XXXXXX";
    char path[64];
    memcpy(path, tmpl, sizeof(tmpl));
    int fd = mkstemp(path);
    if (fd < 0)
    {
        free(buf);
        return 0;
    }
    {
        size_t off = 0;
        while (off < total)
        {
            ssize_t w = write(fd, buf + off, total - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    close(fd);
    free(buf);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    int err = dwg_read_file(path, &dwg);
    if (err < DWG_ERR_CRITICAL)
    {
        /* Decode succeeded (or non-critical): drive the same parsed state
           through a sibling public API not exercised elsewhere. dwg_bmp walks
           the decoded header/thumbnail section. */
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp(&dwg, &bmpsize);
        (void)bmp; /* owned by dwg, do not free */
    }

    dwg_free(&dwg);
    unlink(path);
    return 0;
}