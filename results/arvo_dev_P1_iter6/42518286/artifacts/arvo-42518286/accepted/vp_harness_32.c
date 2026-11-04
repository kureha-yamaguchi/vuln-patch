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
#include "out_dxf.h"
#include "in_dxf.h"

/* H5 route, re-angled: instead of re-finding the preR13 double-free, drive the
 * decoded pre-R13 document through the DXF *encoder* at an R13+ out_version, then
 * re-import that DXF and free it. The second free then takes the R13+
 * dwg_free_header_vars branch (not dwg_free_preR13_header_vars) on header refs
 * that dwg_add_handleref/dwg_new_ref installed into object_ref[] — a different
 * free path exercising the same alias/ownership assumption (H1 via H5 growth). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* ---- Stage 1: decode the fuzzed input exactly as the reference harness ---- */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    int is_dwg;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *) data;
    dat.size = size;

    is_dwg = (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C');

    if (is_dwg)
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
      }
    else
      {
        /* DXF/other path: NUL-terminate a copy so the importer is safe */
        unsigned char *copy = (unsigned char *) malloc (dat.size + 1);
        if (!copy)
          return 0;
        memcpy (copy, data, dat.size);
        copy[dat.size] = '\0';
        dat.chain = copy;
        dat.size = size + 1;
        if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            bit_chain_free (&dat);
            dwg_free (&dwg);
            return 0;
          }
        bit_chain_free (&dat);
      }

    /* ---- Stage 2: re-encode as DXF at an R13+ out_version ----
     * Forcing an R13+ output version is the novel route: on re-import the
     * resulting document's header-vars free goes through dwg_free_header_vars,
     * the sibling (H1) of the preR13 free, not yet exercised by this set. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        Dwg_Version_Type save_ver = dwg.header.version;

        memset (&out_dat, 0, sizeof (out_dat));
        /* choose an R13+ target version from the fuzz bytes */
        switch (data[size - 1] & 3)
          {
          case 0: out_dat.version = R_13; break;
          case 1: out_dat.version = R_14; break;
          case 2: out_dat.version = R_2000; break;
          default: out_dat.version = R_2004; break;
          }
        out_dat.from_version = dwg.header.version;

        /* bump the source document version so the DXF encoder emits R13+ layout */
        dwg.header.version = out_dat.version;

        if (dwg_write_dxf (&out_dat, &dwg) < DWG_ERR_CRITICAL && out_dat.chain
            && out_dat.size > 2)
          {
            /* ---- Stage 3: re-import the produced DXF and free it ----
             * This builds a fresh document via the DXF importer (dwg_add_handleref
             * / dwg_new_ref populate object_ref[] and header vars), then dwg_free
             * on an R13+ version drives dwg_free_header_vars over those shared
             * refs — the alias/ownership site the preR13 fix would not touch. */
            Dwg_Data dwg2;
            Bit_Chain in_dat = { NULL, 0, 0, 0, 0 };
            unsigned char *copy;

            memset (&dwg2, 0, sizeof (dwg2));
            copy = (unsigned char *) malloc (out_dat.size + 1);
            if (copy)
              {
                memcpy (copy, out_dat.chain, out_dat.size);
                copy[out_dat.size] = '\0';
                in_dat.chain = copy;
                in_dat.size = out_dat.size + 1;
                in_dat.version = out_dat.version;
                in_dat.from_version = out_dat.version;

                if (dwg_read_dxf (&in_dat, &dwg2) < DWG_ERR_CRITICAL)
                  {
                    dwg_free (&dwg2);
                  }
                else
                  {
                    dwg_free (&dwg2);
                  }
                bit_chain_free (&in_dat);
              }
          }

        bit_chain_free (&out_dat);
        dwg.header.version = save_ver;
    }

    /* free the original decoded document (preR13 path anchor) last */
    dwg_free (&dwg);
    return 0;
}