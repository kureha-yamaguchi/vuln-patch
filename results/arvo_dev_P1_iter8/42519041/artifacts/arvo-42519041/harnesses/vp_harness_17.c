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

/* H6: obj_string_stream (R2007 object string stream) sibling of the
 * bit_read_B over-read.  Route:
 *   dwg_decode (R2007) -> decode_R2007 -> object decode ->
 *   obj_string_stream(str) -> bit_read_B
 *
 * Anchor: feed the PoC bytes to dwg_decode exactly as the reference
 * harness does (dat.chain = data, dat.size = size), so the recorded
 * R13-R2000 crash still reproduces on the vulnerable build.
 *
 * Explore: build an R2007 container from the same fuzz bytes by
 * rewriting only the version magic, then decode that too.  This drives
 * the SAME input down decode_R2007, where obj_string_stream positions
 * str->byte at the bitsize-derived boundary and calls bit_read_B.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)
        return 0;

    /* ---- Anchor pass: reference-harness byte-to-API mapping ---- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size  = size;
        /* Same call the reference target makes for DWG input. */
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* exercise an output accessor on the decoded data */
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp (&dwg, &bmpsize);
          }
        dwg_free (&dwg);
      }

    /* ---- Exploration pass: force the R2007 branch (H6) ---- */
    /* Build a private copy whose first 6 bytes select R_2007 so that
     * dwg_decode takes VERSION (R_2007) { decode_R2007 }.  The remainder
     * of the buffer (including section-locator/object fields the fuzzer
     * mutates) is left to the library, so an undersized object string
     * stream reaches obj_string_stream -> bit_read_B. */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memcpy (copy, data, size);
            /* AC1021 == R_2007 header magic */
            copy[0] = 'A';
            copy[1] = 'C';
            copy[2] = '1';
            copy[3] = '0';
            copy[4] = '2';
            copy[5] = '1';

            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = copy;
            dat2.size  = size;
            if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
              {
                BITCODE_RL bmpsize = 0;
                (void)dwg_bmp (&dwg2, &bmpsize);
              }
            dwg_free (&dwg2);
            free (copy);
          }
    }

    /* ---- Exploration pass 2: R2004/R2010 streamed layout (H3/H4) ---- */
    /* Another dialect that routes dwg_decode_header_variables through the
     * decompressed-section path (read_2004_section_header), reproducing
     * the same over-read on a different entry branch. */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            Dwg_Data dwg3;
            Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
            memcpy (copy, data, size);
            /* AC1018 == R_2004 */
            copy[0] = 'A';
            copy[1] = 'C';
            copy[2] = '1';
            copy[3] = '0';
            copy[4] = '1';
            copy[5] = '8';

            memset (&dwg3, 0, sizeof (dwg3));
            dat3.chain = copy;
            dat3.size  = size;
            (void)dwg_decode (&dat3, &dwg3);
            dwg_free (&dwg3);
            free (copy);
          }
    }

    return 0;
}