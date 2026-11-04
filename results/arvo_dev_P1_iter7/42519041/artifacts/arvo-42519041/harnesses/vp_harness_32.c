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
 * H2 harness: read_2007_section_header (R2007 / AC1021) path.
 *
 * Route: dwg_decode -> decode_R2007 -> read_r2007_meta_data ->
 *        read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 *
 * The anchor keeps the reference harness's byte-to-API mapping exactly:
 * the fuzz bytes are handed to dwg_decode via a Bit_Chain whose chain = data,
 * size = size (no prefix consumed, no re-encoding).  The recorded PoC therefore
 * still drives the original R13-R2000 header-var bit reader immediately.
 *
 * EXPLORATION (the new route): before the anchored decode, we build a SECOND,
 * synthetic container from the same fuzz bytes that forces the library down the
 * R2007 (AC1021) dialect.  We rewrite the leading magic to "AC1021" and splice
 * the fuzz-controlled bytes into the R2007 file-header / section-map region so
 * the R2007 section-header decoder (read_2007_section_header) runs over a
 * decompressed AcDb:Header buffer and chains into the same per-bit readers.
 * This opens decode_R2007 / read_r2007_meta_data / read_2007_section_header,
 * none of which the accepted set reaches.
 *
 * We deliberately steer AWAY from the pre-R13 decode/free path (the unrelated
 * double-free): any carved magic that is not an R13..R2007 "AC10xx"/"AC1021"
 * code is rejected before dwg_decode, so we never drive decode_preR13.
 */

static int looks_preR13_or_bad(const uint8_t *p, size_t n)
{
    /* require "AC" + at least 4 more magic chars */
    if (n < 6) return 1;
    if (p[0] != 'A' || p[1] != 'C') return 1;
    /* pre-R13 version codes: AC1.xx / MC0.0 / AC2.10 etc.  We only accept the
       modern "AC10xx" family (R13..R2007). */
    if (p[2] != '1') return 1;        /* reject AC2.10 style */
    if (p[3] != '0') return 1;        /* reject AC1.xx         */
    return 0;
}

static void run_decode(const uint8_t *buf, size_t n)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (looks_preR13_or_bad(buf, n))
        return;

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = (unsigned char *)buf;
    dat.size = n;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free(&dwg);
        return;
      }
    dwg_free(&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)   /* dwg_decode rejects anything smaller */
        return 0;

    /* ---- EXPLORATION pass: force the R2007 (AC1021) dialect ---- */
    /* Build a synthetic container that re-uses the whole fuzz payload but
       pins the version magic to AC1021 so decode_R2007 /
       read_2007_section_header run.  The fuzzer owns everything after the
       6-byte magic, including the R2007 file header at 0x80 and the section /
       page map size fields that size the decompressed AcDb:Header buffer. */
    {
        unsigned char *r2007 = (unsigned char *)malloc(size);
        if (r2007)
          {
            memcpy(r2007, data, size);
            /* splice the R2007 magic, leave all other bytes fuzz-controlled */
            r2007[0] = 'A';
            r2007[1] = 'C';
            r2007[2] = '1';
            r2007[3] = '0';
            r2007[4] = '2';
            r2007[5] = '1';
            run_decode(r2007, size);
            free(r2007);
          }
    }

    /* ---- ANCHOR pass: feed the original fuzz bytes unchanged ---- */
    /* Same byte-to-API mapping as the reference harness: the recorded PoC
       (AC1015) reproduces its original route here. */
    run_decode(data, size);

    return 0;
}