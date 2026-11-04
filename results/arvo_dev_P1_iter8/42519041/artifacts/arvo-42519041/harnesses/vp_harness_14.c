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
 * H5: drive dwg_decode down the R2007 (AC1021) branch so that
 *     decode_R2007 -> read_2007_section_header -> dwg_decode_header_variables
 *     -> bit_read_B over-reads a Header section shorter than the field list.
 *
 * We keep the reference harness's byte-to-API mapping for the PoC: the raw
 * (data,size) buffer is handed to dwg_decode via a Bit_Chain exactly as the
 * reference target does (dat.chain = data, dat.size = size).  We only force the
 * version magic in a working copy so the R2007 branch is taken, splicing the
 * fuzzer's bytes into every field that matters.
 *
 * We explicitly steer AWAY from the pre-R13 path (magic < AC1012), which has an
 * unrelated double-free in teardown: we only ever emit AC1021 magic, so
 * dwg_version_hdr_type selects R_2007 and decode_preR13 is never reached.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails if size < 58; require enough to shape a header. */
    if (size < 64)
        return 0;

    /* Make a mutable copy so we can force the R2007 container magic while
     * letting the fuzzer own every other byte (the section locator, pages
     * map, page data, and the Header section that feeds the bit readers). */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force R2007 magic "AC1021" so dwg_decode takes VERSION(R_2007) ->
     * decode_R2007.  This is the only path change we impose; everything after
     * byte 6 is the fuzzer's payload (and the PoC's own bytes when it mutates
     * toward a valid R2007 container). */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    int err = dwg_decode(&dat, &dwg);

    /* Exploration around the anchor: if the decode produced a usable document,
     * walk it through a public read path not exercised by earlier harnesses in
     * this set (dwg_bmp), driving the same decoded state deeper.  Guard on a
     * non-critical result so we don't operate on a half-torn structure. */
    if (err < DWG_ERR_CRITICAL)
      {
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp(&dwg, &bmpsize);
      }

    dwg_free(&dwg);
    free(buf);
    return 0;
}