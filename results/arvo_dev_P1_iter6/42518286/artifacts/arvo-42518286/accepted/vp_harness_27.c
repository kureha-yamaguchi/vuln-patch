#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"
#include "dwg_api.h"

/* H2/H4: drive dwg_free_preR13_header_vars via a NEW route that does not go
 * through dwg_decode: build an in-memory pre-R13 Document with
 * dwg_add_Document (which installs header-var handle-refs through
 * dwg_add_handleref / dwg_new_ref, registering them in object_ref[]), then
 * free it with dwg_free. This exercises the same alias/double-free root cause
 * (header-var ref aliased in object_ref[]) through a public entry point
 * (dwg_new_Document / dwg_add_Document) that no accepted harness calls.
 *
 * The PoC is still anchored through dwg_decode for the 'AC' branch so the
 * recorded seed remains valid, but we reach the region through the add-Document
 * path too, selecting a pre-R13 version from a fuzz byte.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* ---- NEW ROUTE: in-memory pre-R13 document creation + free ---- */
  /* pick a pre-R13 dwg version from the first fuzz byte, spanning the
     R2.x .. R11 range so different version-guarded branches in
     header_variables_r11.spec are taken. */
  if (size >= 1)
    {
      /* Dwg_Version_Type enum: R_INVALID=0, then R_1_1, R_1_2, R_1_4,
         R_2_0, R_2_10, R_2_21, R_2_22, R_2_4, R_2_5, R_2_6, R_9, R_10,
         R_11, R_12, ... all < R_13 are "pre-R13".  Rather than name the
         enum constants (which vary between checkouts), we scan from
         R_INVALID+1 upward and keep the n-th version that is still < R_13. */
      int want = (int)(data[0] % 14) + 1; /* 1..14 pre-R13 slots */
      Dwg_Version_Type ver = R_INVALID;
      int seen = 0;
      int v;
      for (v = (int)R_INVALID + 1; v < (int)R_13; v++)
        {
          seen++;
          if (seen == want)
            {
              ver = (Dwg_Version_Type)v;
              break;
            }
        }
      if (ver == R_INVALID)
        ver = (Dwg_Version_Type)((int)R_13 - 1);

      {
        /* imperial/metric flag from second fuzz byte */
        unsigned imperial = (size >= 2) ? (data[1] & 1) : 0;
        Dwg_Data *doc = dwg_new_Document (ver, (int)imperial, 0);
        if (doc)
          {
            /* Force the pre-R13 free branch: header.version < R_13 selects
               dwg_free_preR13_header_vars inside dwg_free. */
            doc->header.version = ver;
            doc->header.from_version = ver;
            /* free the in-memory document: this walks the header-var refs
               and then the object_ref[] loop -- the same alias/double-free
               site the PoC hits, reached without any file decode. */
            dwg_free (doc);
            free (doc);
          }
      }
    }

  /* ---- ANCHOR: keep the reference harness byte-to-API mapping for the PoC ----
     The recorded PoC starts with 'AC' and crashes through dwg_decode +
     dwg_free. Feed (data,size) to dwg_decode exactly as the reference
     harness does, so the seed still reaches the region. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat;
      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
    }

  return 0;
}