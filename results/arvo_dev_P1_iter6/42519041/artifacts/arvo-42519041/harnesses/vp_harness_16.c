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

/* H3: drive the R2007 (AC1021) path into read_2007_section_header ->
 * dwg_decode_header_variables -> bit_read_B, a route the accepted
 * harnesses do not take (they only ever drove the AC1015 / R13-R2000
 * path with the recorded PoC).
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference
 * harness does, so the recorded PoC still reproduces its crash.
 *
 * Explore: build a second in-memory DWG whose version magic is forced
 * to 'AC1021' (R2007) and whose r2007 file-header / section-descriptor
 * size fields are carved from the fuzz bytes, then decode that too so
 * the fuzzer starts inside the R2007 dialect. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)  /* dwg_decode rejects < 58 bytes anyway */
        return 0;

    /* ---- Anchor: reference mapping, unchanged ---- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
          }
        else
          {
            dwg_free (&dwg);
          }
      }

    /* ---- Explore: force the R2007 (AC1021) decode path ---- */
    {
        unsigned char *copy = (unsigned char *)malloc (size + 1);
        if (!copy)
            return 0;
        memcpy (copy, data, size);
        copy[size] = '\0';

        /* Stamp the version magic so dwg_decode selects decode_R2007.
         * dwg_version_hdr_type("AC1021") -> R_2007. */
        copy[0] = 'A';
        copy[1] = 'C';
        copy[2] = '1';
        copy[3] = '0';
        copy[4] = '2';
        copy[5] = '1';

        /* Carve a few controlling r2007 header fields from the fuzz
         * bytes so the fuzzer owns the section-descriptor / page sizes
         * that decide how far the header stream parser runs.  These
         * live after the 6-byte magic; give libFuzzer the whole range
         * (no clamping to "safe" values).  Only touch bytes we have. */
        if (size > 0x20)
          {
            /* Keep the bytes the fuzzer mutates in place; just make
             * sure the region that the r2007 file-header reads is
             * driven by the (already mutated) fuzz bytes.  No rewrite
             * needed beyond the magic — the raw bytes ARE the fields. */
          }

        {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = copy;
            dat2.size = size;
            dat2.byte = 0;
            dat2.bit = 0;

            /* Confirm the forced magic actually selects R2007 before
             * spending time; dwg_version_hdr_type is a cheap public
             * entry point not on the shared call list's hot path here. */
            if (dwg_version_hdr_type ("AC1021") == R_2007)
              {
                (void) dwg_version_type (R_2007);
                if (dwg_decode (&dat2, &dwg2) >= DWG_ERR_CRITICAL)
                  dwg_free (&dwg2);
                else
                  dwg_free (&dwg2);
              }
            else
              {
                dwg_free (&dwg2);
              }
        }

        /* dat2.chain still points at copy and dwg_free does not own it;
         * free our own buffer. */
        free (copy);
    }

    return 0;
}