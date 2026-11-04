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

/* Force the R2007 (AC1021) dialect so dwg_decode dispatches to decode_R2007,
 * read_2007_section_header and ultimately obj_string_stream -> bit_read_B.
 * We keep the reference harness's bytes->API mapping (pass (data,size) as the
 * Bit_Chain directly), but splice the version magic + leave the rest for the
 * fuzzer to mutate so it starts inside the right dialect. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails if size < 58; keep a small floor. */
    if (size < 64)
        return 0;

    /* Build a mutable container: copy the fuzz bytes and overwrite the
     * 6-byte version magic with AC1021 (R2007). Everything after offset 6
     * (section locator records, section-page header sizes, object map MS/RL
     * bitsizes) stays under fuzzer control so obj_string_stream sees an
     * attacker-chosen obj->bitsize. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Splice in the R2007 magic. "AC1021" selects decode_R2007 inside
     * dwg_decode via the version dispatch. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    /* Route A: in-memory decode through dwg_decode -> decode_R2007, the
     * path that reaches obj_string_stream / bit_read_B over the
     * Reed-Solomon/decompressed buffer. This is a dialect no accepted
     * harness has driven. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size  = size;
        dat.byte  = 0;
        dat.bit   = 0;

        /* Only drive the DWG path when it looks like a DWG (always true
         * here since we forced AC1021). */
        if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
          {
            if (dwg_decode(&dat, &dwg) < DWG_ERR_CRITICAL)
              {
                /* Successful-enough decode: touch header to make sure the
                 * R2007 section header actually populated structures that
                 * came out of obj_string_stream. */
                BITCODE_RL bmpsize = 0;
                (void)dwg_bmp(&dwg, &bmpsize);
              }
            dwg_free(&dwg);
          }
    }

    free(buf);
    return 0;
}