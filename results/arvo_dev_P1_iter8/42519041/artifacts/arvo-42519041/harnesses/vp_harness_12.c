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
 * H5: read_2007_section_header route.
 *
 * Route: dwg_decode (AC1021 / R2007) -> decode_R2007 ->
 *        read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 *
 * We build an R2007 container header in the harness so that dwg_decode takes
 * the VERSION (R_2007) branch (decode_R2007), which is a different entry path
 * into dwg_decode_header_variables than the PoC's R13-R2000 plain layout.
 *
 * The PoC byte-to-API mapping is preserved: the whole (data, size) buffer is
 * handed to dwg_decode as a Bit_Chain, exactly as the reference harness does.
 * We only overwrite the version magic at offset 0..5 so the fuzzer starts
 * inside the R2007 dialect; everything else (the fields the section locator /
 * page map / section sizes use) remains fuzzer-owned so libFuzzer's mutations
 * of the seed drive the undersized-section over-read.
 *
 * We explicitly steer AWAY from the pre-R13 (R11) path (that path has an
 * unrelated double-free teardown bug), by forcing an "AC1021" magic for the
 * R2007 branch and never letting a PRE(R_13) magic through.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    /* dwg_decode bails if size < 58; need enough to carry a header. */
    if (size < 128)
        return 0;

    /* Copy so we can overwrite the version magic to force the R2007 branch. */
    buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Force R2007 container magic "AC1021" so dwg_decode takes decode_R2007,
     * reaching read_2007_section_header -> dwg_decode_header_variables.
     * This also keeps us out of the PRE(R_13) teardown double-free path. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    memset (&dwg, 0, sizeof (dwg));

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Drive the R2007 decode path. On the vulnerable build the undersized
     * decoded Header section makes dwg_decode_header_variables over-read via
     * bit_read_B. On the fixed build this returns and we explore further. */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    dwg_free (&dwg);
    free (buf);
    return 0;
}