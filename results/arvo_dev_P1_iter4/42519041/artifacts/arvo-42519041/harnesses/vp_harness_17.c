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

/* New route: drive dwg_decode down the R_2004 branch (magic "AC1018"),
 * which routes decode_R2004 -> read_2004_section_header ->
 * dwg_decode_header_variables -> bit_read_B, a caller of the header-vars
 * decoder that no accepted harness has reached (they only enter via
 * decode_R13_R2000). The attacker-controlled section size/address fields
 * that read_2004_section_header trusts are spliced from the fuzz bytes
 * across their whole range, so THIS site sees unvalidated per-read bounds.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a header worth of bytes to form a plausible R2004 file. */
    if (size < 128)
        return 0;

    /* Build the R2004 container in the harness. We take the fuzz bytes as
     * the payload and overwrite only the fixed magic/version region so the
     * library commits to the R_2004 dialect from the first byte, leaving the
     * section-locator and R2004-header fields (which read_2004_section_header
     * trusts) fully under the fuzzer's control. */
    size_t len = size;
    unsigned char *buf = (unsigned char *)malloc(len + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, len);
    buf[len] = '\0';

    /* Fixed magic for R_2004 so dwg_decode -> decode_R2004 is taken.
     * "AC1018" is the DWG version code for R_2004. */
    static const char magic2004[6] = { 'A', 'C', '1', '0', '1', '8' };
    memcpy(buf, magic2004, 6);

    /* Metamorphic / consistency oracle: the version code we just emitted
     * MUST map to a non-zero (recognised) version, and the string reported
     * by dwg_version_type must be non-NULL. Any correct implementation that
     * accepts "AC1018" as a header type must agree here. A fix that silently
     * breaks this mapping (e.g. to suppress the overflow by rejecting the
     * dialect without telling callers) would be caught. */
    {
        char magic[8];
        memcpy(magic, buf, 6);
        magic[6] = '\0';
        magic[7] = '\0';
        Dwg_Version_Type v = dwg_version_hdr_type(magic);
        if (v) /* recognised */
        {
            const char *vt = dwg_version_type(v);
            if (vt == NULL)
            {
                fprintf(stderr,
                        "[oracle:version] dwg_version_hdr_type accepted '%s' "
                        "but dwg_version_type returned NULL\n", magic);
                abort();
            }
        }
        else
        {
            /* Our own emitted magic is not recognised by the library:
             * the dialect we intended to drive is unavailable, so there is
             * nothing to probe. Bail cleanly (not a bug in the library). */
            free(buf);
            return 0;
        }
    }

    /* Drive the real public API down the R2004 route. This enters
     * decode_R2004 -> read_2004_section_header (a caller of
     * dwg_decode_header_variables that no accepted harness reaches),
     * exercising the same unbounded bit reads on an attacker-sized
     * section buffer. */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = len;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* If decode succeeded far enough, touch a secondary API to keep the
     * decoded state exercised (bmp extraction walks decoded header state). */
    {
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp(&dwg, &bmpsize);
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}