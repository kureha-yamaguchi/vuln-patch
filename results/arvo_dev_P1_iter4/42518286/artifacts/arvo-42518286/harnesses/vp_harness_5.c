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

/* H4: dwg_add_handleref / dwg_new_ref ownership assumption.
 *
 * Anchor: feed (data,size) to dwg_decode just like the reference harness,
 * so the recorded PoC ('AC1010 ....') still drives the preR13 header-var
 * decode path that registers handlerefs in both the header vars and the
 * global object_ref array, then dwg_free double-frees them.
 *
 * New route: before the anchor decode, build a fresh preR13 (R_11) document
 * via the public dwg_add_* API (dwg_add_Document + dwg_add_handleref) with
 * fuzzer-controlled, repeated handle values to force creation of duplicate
 * handlerefs that alias object_ref entries, then free it. This exercises
 * dwg_add_handleref / dwg_new_ref ownership directly on a new path that no
 * accepted harness takes.
 */

extern Dwg_Data *dwg_add_Document (const Dwg_Version_Type version,
                                   const int imperial);
extern Dwg_Object_Ref *dwg_add_handleref (Dwg_Data *restrict dwg,
                                          const int code,
                                          const unsigned long absref,
                                          const Dwg_Object *restrict obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Route A: public document-construction path (H4) ---- */
    {
        Dwg_Data *dwg = dwg_add_Document (R_11, /* imperial */ 1);
        if (dwg)
          {
            /* Carve a handful of handle codes/absrefs from the fuzz bytes and
             * add them repeatedly so dwg_add_handleref may hand back a
             * duplicate / aliased ref that ends up owned twice. Give the
             * fuzzer the whole range of the controlling fields. */
            size_t n = size < 16 ? size : 16;
            for (size_t i = 0; i + 1 < n; i += 2)
              {
                int code = (int)data[i];
                unsigned long absref = (unsigned long)data[i + 1];
                /* Add each one twice to provoke duplicate registration. */
                (void)dwg_add_handleref (dwg, code, absref, NULL);
                (void)dwg_add_handleref (dwg, code, absref, NULL);
              }
            dwg_free (dwg);
            free (dwg);
          }
    }

    /* ---- Route B: anchor decode path (keeps the PoC valid as a seed) ---- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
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