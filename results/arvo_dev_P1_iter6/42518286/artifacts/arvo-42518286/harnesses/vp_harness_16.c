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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
        return 0;

    /* ---- Route 1 (H1): force an R13+ container so dwg_free takes the
       dwg_free_header_vars branch instead of dwg_free_preR13_header_vars.
       We splice a fixed R2000-era magic over the leading version bytes of a
       COPY of the fuzz input, so dwg_decode selects the R13..R2000 dialect
       and dwg->header.version >= R_13. Then dwg_free exercises the R13+
       header-var free path on refs that dwg_add_handleref/dwg_new_ref may
       also have registered in object_ref[] -- the sibling double-free. ---- */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
            {
                Dwg_Data dwg;
                Bit_Chain dat = { NULL, 0, 0, 0, 0 };

                memcpy (copy, data, size);
                /* Overwrite the 6-byte magic with an R2000 version string.
                   This is the only forced field; everything else (section
                   locator, header-variables section, offsets/counts) stays
                   under the fuzzer's control so it can drive the R13+ header
                   handle fields independently. */
                copy[0] = 'A';
                copy[1] = 'C';
                copy[2] = '1';
                copy[3] = '0';
                copy[4] = '1';
                copy[5] = '5';

                memset (&dwg, 0, sizeof (dwg));
                dat.chain = copy;
                dat.size = size;
                dat.byte = 0;
                dat.bit = 0;

                /* Same byte-to-API mapping as the reference harness's 'AC'
                   branch: pass (chain,size) to dwg_decode, then dwg_free the
                   partially (or fully) built dwg regardless of decode result. */
                (void)dwg_decode (&dat, &dwg);
                dwg_free (&dwg);

                free (copy);
            }
    }

    /* ---- Anchor: the PoC's own path, verbatim. Keep the reference harness's
       exact byte-to-API mapping so the seeded PoC still reaches the recorded
       pre-R13 site. On the fixed build this runs to completion after the H1
       route above, letting the fuzzer mutate around both dialects. ---- */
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
                    return 0;
                }
            dwg_free (&dwg);
        }

    return 0;
}