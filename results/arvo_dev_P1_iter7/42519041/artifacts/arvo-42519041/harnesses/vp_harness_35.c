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

/* Drive the PoC bytes exactly as the reference harness does (anchor),
   then re-run with the version magic forced to the R2007 / R2010+ dialects
   so that decode_R2007 / decode_R2004 reach obj_string_stream -> bit_read_B
   (sibling hypothesis H3). */

static void try_decode (const uint8_t *buf, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* same gate the reference harness applies before dwg_decode */
    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return;
          }
      }
    else
      {
        dwg_free (&dwg);
        return;
      }

    dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 bytes anyway */
      return 0;

    /* -------- ANCHOR --------
       Feed the PoC bytes to the real API exactly like the reference harness:
       (data, size) straight into a Bit_Chain, no re-encoding, no prefix. */
    try_decode (data, size);

    /* -------- EXPLORE: R2007 route --------
       Splice an R2007 magic over the start so decode routes into
       decode_R2007 -> read_2007_section_header -> dwg_decode_header_variables,
       and the object decode path -> obj_string_stream -> bit_read_B.
       Everything after the 6-byte magic stays fuzzer-controlled, so the
       MS size / RL bitsize fields that obj_string_stream trusts are carved
       from the live input range. */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            memcpy (copy, data, size);
            /* AC1021 == R_2007 */
            memcpy (copy, "AC1021", 6);
            try_decode (copy, size);
            free (copy);
          }
    }

    /* -------- EXPLORE: R2010+ route --------
       AC1024 == R_2010. dwg_decode takes read_r2007_init() then decode_R2004,
       i.e. read_2004_section_header -> dwg_decode_header_variables and the
       paged-object decode -> obj_string_stream on a heap buffer sized by the
       decompressor (H1/H3). This drives read_r2007_init, a not-yet-exercised
       entry into the region, via the public dwg_decode path. */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            memcpy (copy, data, size);
            memcpy (copy, "AC1024", 6);
            try_decode (copy, size);
            free (copy);
          }
    }

    /* -------- EXPLORE: R2007 with a fuzzer-chosen magic byte --------
       Let the fuzzer pick between the R2007-family version codes by using one
       of the input bytes to select the 5th magic character, widening reach
       into the AC102x section-paged variants (AC1021/AC1024/AC1027). */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            static const char *magics[] = { "AC1021", "AC1024", "AC1027",
                                            "AC1032", "AC1018" };
            unsigned sel = data[6] % 5u;
            memcpy (copy, data, size);
            memcpy (copy, magics[sel], 6);
            try_decode (copy, size);
            free (copy);
          }
    }

    return 0;
}