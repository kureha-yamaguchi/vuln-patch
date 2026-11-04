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

/* H2: read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 *
 * Route in: dwg_read_file is the public entry, but it wants a filename;
 * the reference harness instead calls dwg_decode on an in-memory Bit_Chain.
 * We keep that EXACT byte-to-API mapping so the recorded PoC stays valid,
 * and steer toward the R2007 (AC1021) container so decode_R2007 ->
 * read_r2007_meta_data -> read_2007_section_header runs the same per-bit
 * header-variable readers over a decompressed heap buffer whose size comes
 * from the page/section map -- the sibling of the R13 off-by-one guard.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 bytes */
        return 0;

    /* We must feed the bytes to dwg_decode the SAME way the reference
     * harness does: chain points at a buffer of exactly 'size' bytes.
     * To let mutations explore the R2007 path while still passing the
     * recorded PoC untouched, we copy into our own buffer (same length)
     * and, ONLY when the input does not already carry a recognised AC
     * magic, stamp the AC1021 magic into the first 6 bytes. The PoC
     * starts with "AC1015" and so flows through verbatim. */

    unsigned char *buf = (unsigned char *)malloc (size);
    if (!buf)
        return 0;
    memcpy (buf, data, size);

    /* Does it already start with an AC10xx / AC1021 magic? */
    int has_ac = (buf[0] == 'A' && buf[1] == 'C' &&
                  buf[2] == '1' && buf[3] == '0');
    if (!has_ac)
      {
        /* Steer unseeded/mutated inputs into the R2007 dialect so the
         * fuzzer starts inside read_2007_section_header's call graph. */
        memcpy (buf, "AC1021", 6);
      }

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Only drive the DWG decoder (the 'A','C' branch of the reference
     * harness). This reaches dwg_decode -> decode_R2007 (for AC1021) or
     * decode_R13_R2000 (for AC1015, the PoC), both of which funnel into
     * dwg_decode_header_variables -> bit_read_B. */
    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* Exploration: a second decode of the same bytes re-enters
             * the section-header readers over freshly allocated heap
             * buffers, exercising re-entrant use of the same guard. */
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = buf;
            dat2.size  = size;
            dat2.byte  = 0;
            dat2.bit   = 0;
            if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
              dwg_free (&dwg2);
            else
              dwg_free (&dwg2);
          }
        dwg_free (&dwg);
      }

    free (buf);
    return 0;
}