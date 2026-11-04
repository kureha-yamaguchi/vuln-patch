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

/* H2: drive decode_R2004 -> read_2004_section_header -> dwg_decode_header_variables
 * via the public dwg_decode() API, forcing the AC1018 (R2004) dialect so bit_read_B
 * can over-read from the R2004 header-section path rather than the R13-R2000 path.
 *
 * Anchor: pass (data,size) to dwg_decode exactly like the reference harness so the
 * recorded PoC still reaches the original crash site unchanged.
 * Explore: a second decode on a copy whose magic is forced to 'AC1018', with fuzz
 * bytes spliced into the R2004 section-map / header fields.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 bytes anyway */
        return 0;

    /* ---- EXPLORATION: exercise a not-yet-covered public helper ---- */
    /* Use the first 6 bytes as a version magic probe through the real API. */
    {
        char magic[8];
        Dwg_Version_Type ver;
        memcpy (magic, data, 6);
        magic[6] = '\0';
        magic[7] = '\0';
        ver = dwg_version_hdr_type (magic);        /* not in covered list */
        (void) dwg_version_type (ver);             /* not yet exercised */
    }

    /* ---- ANCHOR: feed the PoC bytes to dwg_decode exactly as the reference harness ---- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *) data;
        dat.size = size;
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
          }
        else
          {
            dwg_free (&dwg);
          }
      }

    /* ---- NEW ROUTE: force the R2004 (AC1018) dialect ---------------------------- */
    /* Build an owned copy, overwrite the magic with 'AC1018', and let the fuzzer own
     * the R2004 2004-file-header / section-map fields. decode_R2004 then descends into
     * read_2004_section_header and dwg_decode_header_variables -> bit_read_B. */
    {
        unsigned char *copy = (unsigned char *) malloc (size);
        if (!copy)
            return 0;
        memcpy (copy, data, size);

        /* Force the R2004 selector magic. */
        copy[0] = 'A';
        copy[1] = 'C';
        copy[2] = '1';
        copy[3] = '0';
        copy[4] = '1';
        copy[5] = '8';

        {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = copy;
            dat2.size = size;
            /* dwg_decode: AC1018 -> decode_R2004 -> read_2004_section_header
             *             -> dwg_decode_header_variables -> bit_read_B */
            (void) dwg_decode (&dat2, &dwg2);
            dwg_free (&dwg2);
        }

        free (copy);
    }

    return 0;
}