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

/* H5: drive the fuzz bytes through dwg_decode (same byte-to-API mapping as
   the reference harness for the PoC anchor), then diverge: build a SECOND
   programmatic document via dwg_add_Document for a pre-R13 version, exercise
   dwg_add_handleref / dwg_new_ref producers through that document, and free
   both.  This reaches dwg_free along the dwg_add_Document route (H5) that the
   reference harness does not take, while keeping the PoC anchor intact. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Anchor: exact reference-harness mapping for the PoC ---- */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;

    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            /* still try the exploration path below */
          }
        else
          {
            dwg_free (&dwg);
          }
      }

    /* ---- Exploration (H5): programmatic add API path, pre-R13 ---- */
    /* Carve a version selector and some handle values from the fuzz bytes,
       so libFuzzer controls which handlerefs get inserted. */
    if (size >= 8)
      {
        Dwg_Data *add = dwg_add_Document (R_11 /* pre-R13 */, 0,
                                          0 /* imperial */);
        if (add)
          {
            /* Insert handlerefs driven by the fuzz bytes; these refs are
               both returned to us and registered into add->object_ref via
               dwg_new_ref -- exactly the aliasing the root cause describes. */
            unsigned nhandles = (unsigned)(data[0] & 0x0f);
            size_t off = 1;
            for (unsigned i = 0; i < nhandles && off + 4 <= size; i++)
              {
                BITCODE_H ref;
                unsigned long value =
                    ((unsigned long)data[off] << 24) |
                    ((unsigned long)data[off + 1] << 16) |
                    ((unsigned long)data[off + 2] << 8) |
                    ((unsigned long)data[off + 3]);
                off += 4;
                /* code 0..5 varies the handle encoding */
                ref = dwg_add_handleref (add, (int)(data[0] >> 4) & 7,
                                         value, NULL);
                (void)ref;
              }

            /* Free the programmatic document -- reaches dwg_free along the
               dwg_add_Document route (H5), freeing object_ref entries that
               alias the handlerefs returned above. */
            dwg_free (add);
            free (add);
          }
      }

    return 0;
}