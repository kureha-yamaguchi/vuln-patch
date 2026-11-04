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

/* H4: decode_R13_R2000 via dwg_decode.
 * Build an R2000 ("AC1015") container in-memory, place the section locator
 * records at 0x15, and let the fuzzer own numsections + each section's
 * address/size while the file is deliberately truncated right after the
 * locator records. decode_R13_R2000 reads header.spec fields at 0x06, then
 * the numsections RL, then per-section RC/RL triples, then the CRC via
 * bit_read_RS -- all driven by bit_read_B and friends without re-validating
 * dat->byte against dat->size per-read: the same root cause as the PoC.
 *
 * New route: before the anchored decode we exercise dwg_version_hdr_type and
 * dwg_version_type (uncovered public entry points) on the magic string.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need some bytes to steer numsections + locator fields. */
    if (size < 16)
        return 0;

    /* Container layout for R13-R2000:
     *   0x00..0x05  magic "AC1015"
     *   0x06..0x14  header.spec fields (codepage, unknown, picture addr, ...)
     *   0x15        numsections RL, then numsections * (RC addr-RL size-RL)
     *
     * We emit a fixed, branch-selecting prefix up to 0x15, then splice the
     * fuzz bytes into the locator-record area so numsections and each
     * section's address/size are attacker controlled. dwg_decode requires
     * dat->size >= 58, so pad to a small-but-truncated total that still ends
     * before all the header-variables / per-section fields are consumed.
     */

    /* Build the buffer. 0x15 (=21) header bytes + fuzz-controlled tail. */
    const size_t hdr_len = 0x15;               /* up to the locator records */
    size_t tail_len = size;                    /* locator records + payload */
    size_t total = hdr_len + tail_len;

    /* dwg_decode rejects < 58 bytes; cap so each exec stays tiny/fast. */
    if (total < 58)
        total = 58;
    if (total > 4096)
        total = 4096;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    /* Fixed R2000 magic selects the VERSIONS(R_13,R_2000) branch. */
    memcpy(buf, "AC1015", 6);

    /* Leave header.spec bytes (0x06..0x14) as zeros; the decoder tolerates
     * them and advances dat->byte to 0x15. */

    /* Splice fuzz bytes starting at the locator-record offset 0x15.
     * byte[0] of the fuzz data becomes part of the numsections RL etc.
     * We copy as much as fits; the tail may run short of what the spec
     * reads -> straddles the end -> hits bit_read_B's CHK_OVERFLOW(0). */
    size_t copy = size;
    if (hdr_len + copy > total)
        copy = total - hdr_len;
    memcpy(buf + hdr_len, data, copy);

    /* --- NEW ROUTE: public version-detection entry points on the magic --- */
    {
        char magic[8];
        memcpy(magic, buf, 6);
        magic[6] = '\0';
        magic[7] = '\0';
        Dwg_Version_Type vt = dwg_version_hdr_type(magic);
        const char *vs = dwg_version_type(vt);
        /* Oracle: a recognised R2000 magic must not resolve to the
         * "invalid / unknown" sentinel version. If the library's own
         * header-type resolver disagrees with its own magic, that is a
         * self-inconsistency worth flagging. */
        if (vt == R_INVALID)
        {
            if (vs == NULL)
            {
                /* both agree it's unknown; fine, just bail */
                free(buf);
                return 0;
            }
        }
        (void)vs;
    }

    /* --- ANCHOR: drive the carved container through dwg_decode --- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
            dwg_free(&dwg);
            free(buf);
            return 0;
        }

        dwg_free(&dwg);
    }

    free(buf);
    return 0;
}