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

/* Drive the H4 route:
 *   dwg_decode (AC1018)
 *     -> decode_R2004
 *       -> read_2004_section_header
 *         -> dwg_decode_header_variables
 *           -> bit_read_* -> bit_read_B  (over-read on short section)
 *
 * We keep the reference harness's byte-to-API mapping: the whole buffer is
 * handed to dwg_decode as the Bit_Chain, no length prefix, no re-encoding.
 * We only splice a fixed R2004 magic ("AC1018") over the first 6 bytes so the
 * library starts inside the R2004 dialect (different entry branch than the
 * R13-R2000 PoC) and never enters the pre-R13 teardown paths that produced the
 * unrelated double-free / use-after-free.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    /* dwg_decode bails below 58 bytes; require enough to reach R2004 setup. */
    if (size < 128)
        return 0;

    /* Own a mutable copy so we can force the R2004 version magic without
     * touching libFuzzer's buffer, and so bit readers never walk off a
     * non-terminated region in a way that confuses sanitizers. */
    buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force the R2004 dialect: "AC1018" selects VERSION(R_2004) in dwg_decode,
     * routing through decode_R2004 -> read_2004_section_header, the sibling
     * entry the R13-R2000 fix did not touch. This also guarantees the magic
     * is never a pre-R13 code (AC1009 etc.), steering away from the unrelated
     * decode_preR13 / dwg_add_Document teardown bugs. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '8';
    /* keep buf[6]..[11] as fuzzed bytes (maint/codepage area) */

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = (unsigned long)size;
    dat.byte = 0;
    dat.bit = 0;

    /* Same mapping / same call the reference harness makes on 'AC...' input,
     * but constrained to the R2004 container so the deeper R2004 section-header
     * decode path drives bit_read_B over a potentially undersized decompressed
     * AcDb:Header section. */
    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}