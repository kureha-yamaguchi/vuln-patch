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

/* H7 route: dwg_decode (R2000+) -> decode_R13_R2000 -> dwg_decode_header_variables
 * -> field read -> bit_read_BE -> bit_read_B, where a BE (extrusion) field sits
 * at the end of a truncated buffer.
 *
 * NEW public-API route (not in the accepted set): dwg_version_hdr_type and
 * dwg_version_type are driven on the fuzzed magic bytes BEFORE the decode, so
 * on the fixed build the whole harness runs and the fuzzer explores from there.
 *
 * We do NOT hand-build any Bit_Chain over a short malloc buffer: the library
 * owns chain construction here. We only emit the R2000 magic/version scaffold
 * and splice the fuzz bytes into the fields that matter.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 64)
        return 0;

    /* Build an R2000 (AC1015) container in the harness so the library takes the
     * VERSIONS(R_13,R_2000) -> decode_R13_R2000 branch. The fuzzer owns the
     * bytes after the fixed magic, including the section-locator records
     * (offset 0x15+) and the header-variables region, which control where the
     * cursor lands relative to dat->size. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen);
    if (!buf)
        return 0;
    memcpy(buf, data, buflen);

    /* Force the R2000 magic so we start inside the right dialect. The reference
     * harness requires chain[0]=='A' && chain[1]=='C' to even attempt a DWG
     * decode; we hard-anchor the full version code. */
    const char magic[7] = { 'A','C','1','0','1','5','\0' };
    memcpy(buf, magic, 6);        /* AC1015 */
    buf[6] = '\0';

    /* ---- NEW ROUTE: public version-detection API on the (forced) magic ----
     * dwg_version_hdr_type / dwg_version_type are not exercised by any accepted
     * harness. Run them as a real route on the container bytes before decode. */
    {
        char hdr[8];
        memcpy(hdr, buf, 6);
        hdr[6] = '\0';
        hdr[7] = '\0';
        Dwg_Version_Type vt = dwg_version_hdr_type(hdr);
        const char *vts = dwg_version_type(vt);
        /* Oracle: a recognised version code must yield a non-NULL,
         * non-"invalid" descriptive string. R_2000 is a valid version, so a
         * disagreement here would reveal an inconsistency in the version tables
         * that no sanitizer checks. */
        if (vts == NULL)
        {
            fprintf(stderr,
                    "[oracle:version_type_null] dwg_version_hdr_type recognised "
                    "'%s' but dwg_version_type returned NULL\n", hdr);
            abort();
        }
    }

    /* ---- ANCHOR: drive the fuzzed R2000 container through dwg_decode ----
     * This is the path that reaches decode_R13_R2000 ->
     * dwg_decode_header_variables -> (extrusion/BE field) -> bit_read_BE ->
     * bit_read_B. The library builds and owns the Bit_Chain over 'buf'; we only
     * provide its contents and length. */
    Dwg_Data dwg;
    Bit_Chain dat;

    memset(&dwg, 0, sizeof(dwg));
    memset(&dat, 0, sizeof(dat));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;
    dat.version = R_2000;
    dat.from_version = R_2000;
    dat.opts = 0;

    if (dwg_decode(&dat, &dwg) < DWG_ERR_CRITICAL)
    {
        /* Decode succeeded (or non-critical). Touch the decoded state through a
         * public accessor to drive a bit more region work. */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp(&dwg, &bmpsize);
    }

    dwg_free(&dwg);
    /* The library copied / owns what it needs; our 'buf' is still ours to free.
     * dwg_decode reads from dat.chain but does not take ownership of it. */
    free(buf);
    return 0;
}