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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size <= 2)
        return 0;

    /* Anchor: keep the reference harness byte-to-API mapping exactly.
       The PoC starts with 'A''C' and is driven into dwg_decode as-is. */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    memset (&dwg, 0, sizeof (dwg));

    if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
        return 0;

    /* This is the anchored call: the recorded PoC crashes here on the
       vulnerable build (internal error-path dwg_free in dwg_new_ref). */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* ---- New route (H10): drive the successfully decoded document
       through an R2000 encode so that on re-decode the CLASSES section
       and custom-class objects are torn down via dwg_free_variable_type /
       dwg_free_variable_no_class, a path no accepted harness walks.
       We own out_dat and the second document, so we free each exactly
       once - no deliberate double-free of a library-owned document. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        memset (&out_dat, 0, sizeof (out_dat));
        bit_chain_set_version (&out_dat, &dat);

        /* Force the R2000 (AC1015) dialect: this is the dialect whose
           classes dispatch to dwg_free_variable_type on teardown. */
        out_dat.version = R_2000;
        dwg.header.version = R_2000;

        if (dwg_encode (&dwg, &out_dat) < DWG_ERR_CRITICAL && out_dat.chain
            && out_dat.size > 2)
          {
            Dwg_Data dwg2;
            Bit_Chain in_dat = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            in_dat.chain = out_dat.chain;
            in_dat.size = out_dat.size;
            in_dat.byte = 0;
            in_dat.bit = 0;
            in_dat.version = out_dat.version;

            if (dwg_decode (&in_dat, &dwg2) < DWG_ERR_CRITICAL)
              {
                /* Oracle: re-encoding an R2000 document should not
                   invent classes out of nothing relative to the source
                   if the source already had classes. A correct
                   implementation keeps num_classes bounded and the
                   dwg_class pointer consistent with num_classes. */
                if (dwg2.num_classes && !dwg2.dwg_class)
                  {
                    fprintf (stderr,
                             "[oracle:class-null] num_classes=%u but "
                             "dwg_class==NULL\n",
                             (unsigned)dwg2.num_classes);
                    abort ();
                  }
                if (dwg2.num_object_refs && !dwg2.object_ref)
                  {
                    fprintf (stderr,
                             "[oracle:ref-null] num_object_refs=%u but "
                             "object_ref==NULL\n",
                             (unsigned)dwg2.num_object_refs);
                    abort ();
                  }
              }
            /* Tear down the freshly decoded R2000 document exactly once.
               This drives dwg_free_variable_type on any custom-class
               objects - the new region route. */
            dwg_free (&dwg2);
          }

        if (out_dat.chain)
          bit_chain_free (&out_dat);
    }

    /* Tear down the original document exactly once. The library owns it;
       we free it a single time (same ownership rule as the reference
       harness). */
    dwg_free (&dwg);
    return 0;
}