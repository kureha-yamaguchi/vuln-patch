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
#include "dwg_api.h"

/* H4: dwg_add_Document / dwg_new_Document — in-memory document creation,
 * version chosen by fuzz byte, then dwg_free exercises the same
 * header-var / object_ref[] alias/double-free mismatch. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* ---- Route A: in-memory document, version chosen by fuzz byte ---- */
    /* Pick a version from the fuzz byte, spanning pre-R13 and R13+ so the
     * dwg_free dispatch takes both dwg_free_preR13_header_vars and
     * dwg_free_header_vars branches. */
    const Dwg_Version_Type versions[] = {
        R_1_1, R_1_2, R_1_4, R_2_0, R_2_10, R_2_21, R_2_22,
        R_1_001, R_2_4, R_2_6, R_9, R_10, R_11,
        R_13, R_14, R_2000, R_2004, R_2007, R_2010,
        R_2013, R_2018
    };
    const size_t nvers = sizeof (versions) / sizeof (versions[0]);

    unsigned vsel = data[0] % nvers;
    int imperial = (data[1] & 1) ? 1 : 0;
    Dwg_Version_Type ver = versions[vsel];

    {
        Dwg_Data *dwg = dwg_new_Document (ver, imperial, 0 /*loglevel*/);
        if (dwg)
          {
            /* Add a handful of objects driven by the fuzz bytes so the
             * object_ref[] array and header-var refs both get populated. */
            unsigned nadd = size >= 3 ? (data[2] & 0x0f) : 0;
            for (unsigned i = 0; i < nadd; i++)
              {
                dwg_add_LINE (dwg_model_space_ref (dwg),
                              (const dwg_point_3d *)&(dwg_point_3d){ 0.0, 0.0, 0.0 },
                              (const dwg_point_3d *)&(dwg_point_3d){ 1.0, 1.0, 0.0 });
              }
            /* This is the H4 anchor: freeing a document whose header-var refs
             * were installed via dwg_add_handleref/dwg_new_ref and also live
             * in object_ref[]. */
            dwg_free (dwg);
            free (dwg);
          }
    }

    /* ---- Route B: standard decode path on the main input (the PoC anchor) ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;

        if (size > 2 && data[0] == 'A' && data[1] == 'C')
          {
            if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
              {
                dwg_free (&dwg);
                return 0;
              }
            dwg_free (&dwg);
          }
    }

    return 0;
}