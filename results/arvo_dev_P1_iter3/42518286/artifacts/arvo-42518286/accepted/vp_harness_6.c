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

/* dwg_bmp is a public API declared in dwg.h:
     EXPORT unsigned char *dwg_bmp (const Dwg_Data *restrict, BITCODE_RL *restrict);
   We drive the AC1010 PoC bytes through dwg_decode, then exercise the
   thumbnail/BMP extraction path (as the dwgbmp program does) before the
   terminal dwg_free, so the same aliased handlerefs reach the free logic
   through a different public entry than the reference harness used. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 3)
        return 0;

    /* Keep the reference harness's bytes->API mapping: feed (data,size)
       straight into the bit chain, no re-encoding, no length prefix. */
    dat.chain = (unsigned char *)data;
    dat.size = size;

    memset (&dwg, 0, sizeof (dwg));

    /* Only the DWG path reaches the pre-R13 decode / dwg_add_Document /
       dwg_add_handleref region named in the crash. Match the reference
       harness gate. */
    if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
        return 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: the BMP/thumbnail extraction entry point that the dwgbmp
       program uses before bmp_free_dwg -> dwg_free. This walks the decoded
       dwg (object_ref, header vars, thumbnail chain) through a public API
       that no accepted harness calls, driving the same aliased refs. */
    {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        /* Touch the returned buffer so the extraction work is real and not
           elided; dwg_bmp returns a pointer into dwg->thumbnail.chain which
           dwg_free will later release, so do not free it here. */
        if (bmp && bmpsize)
          {
            volatile unsigned char sink = 0;
            BITCODE_RL probe = bmpsize < 64 ? bmpsize : 64;
            for (BITCODE_RL i = 0; i < probe; i++)
                sink ^= bmp[i];
            (void)sink;
          }
    }

    /* Terminal free: this reaches dwg_free along the bmp extraction route
       (post-thumbnail), exercising the object_ref[] / header-var ownership
       aliasing that the preR13 fix may not have hardened on this path. */
    dwg_free (&dwg);

    return 0;
}