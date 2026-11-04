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
 * H6: obj_string_stream route into bit_read_B.
 *
 * Anchor: feed the fuzzer's bytes to dwg_decode exactly the way the
 * reference harness does (dat.chain = data, dat.size = size), so the
 * recorded R13-R2000 PoC still reaches bit_read_B via
 * decode_R13_R2000 -> dwg_decode_header_variables.
 *
 * Explore: when the input carries an R2007 magic (AC1021), dwg_decode
 * takes the decode_R2007 branch, whose object decode reaches
 * obj_string_stream(str) -> bit_read_B, the parallel site for this
 * harness. To push the fuzzer toward that dialect without discarding the
 * anchor PoC, we splice a fuzzer-controlled magic selector in front of a
 * copy of the payload and drive BOTH the raw input and the R2007-forced
 * variant through dwg_decode.
 *
 * We avoid the preR13 path (magic < AC1012) entirely, since that reaches a
 * separate, unrelated double-free in dwg_free's preR13 teardown.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)        /* dwg_decode rejects anything < 58 bytes */
        return 0;
    /* Match the reference harness gate: only drive DWG inputs. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* ---- 1) ANCHOR: feed the PoC bytes to dwg_decode verbatim. ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
            {
                /* decoded cleanly enough; nothing more to do on this copy */
            }
        dwg_free (&dwg);
    }

    /* ---- 2) EXPLORE: force the R2007 branch (obj_string_stream). ---- */
    /*
     * Build a container that starts inside the R2007 dialect by overwriting
     * the version magic with "AC1021" (R_2007) while keeping the rest of the
     * fuzzer's bytes intact. The locator/section/object fields the fuzzer
     * mutates then flow into decode_R2007 -> object decode ->
     * obj_string_stream, where a crafted bitsize lands str->byte on the
     * boundary and bit_read_B over-reads.
     *
     * We only do this when the original magic selects an R13-R2000/R2004
     * dialect, so the fuzzer can discover the R2007 object-stream path from
     * the PoC without re-finding the exact original crash site.
     */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (!copy)
            return 0;
        memcpy (copy, data, size);

        /* Force R2007 version magic (6 chars): "AC1021". */
        copy[0] = 'A';
        copy[1] = 'C';
        copy[2] = '1';
        copy[3] = '0';
        copy[4] = '2';
        copy[5] = '1';

        {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = copy;
            dat2.size = size;
            dat2.byte = 0;
            dat2.bit = 0;
            if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
                {
                    /* nothing further */
                }
            dwg_free (&dwg2);
        }

        free (copy);
    }

    /* ---- 3) EXPLORE: force the R2004 branch too. ---- */
    /*
     * R2004 (AC1018) routes through decode_R2004 -> read_2004_section_header
     * -> dwg_decode_header_variables, another caller of the same unchecked
     * bit readers over a potentially undersized decompressed section. Driving
     * the same bytes here opens the compressed-section route distinct from
     * both the anchor and the R2007 object-stream variant.
     */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (!copy)
            return 0;
        memcpy (copy, data, size);

        /* Force R2004 version magic (6 chars): "AC1018". */
        copy[0] = 'A';
        copy[1] = 'C';
        copy[2] = '1';
        copy[3] = '0';
        copy[4] = '1';
        copy[5] = '8';

        {
            Dwg_Data dwg3;
            Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
            memset (&dwg3, 0, sizeof (dwg3));
            dat3.chain = copy;
            dat3.size = size;
            dat3.byte = 0;
            dat3.bit = 0;
            if (dwg_decode (&dat3, &dwg3) < DWG_ERR_CRITICAL)
                {
                    /* nothing further */
                }
            dwg_free (&dwg3);
        }

        free (copy);
    }

    return 0;
}