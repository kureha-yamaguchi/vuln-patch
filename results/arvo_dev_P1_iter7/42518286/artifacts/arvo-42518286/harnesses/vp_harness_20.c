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

/* dwg_bmp is a public entry declared in dwg.h:
   EXPORT unsigned char *dwg_bmp (const Dwg_Data *restrict, BITCODE_RL *restrict);
   It is the thumbnail/BMP extraction path used by dwgbmp.c, whose
   bmp_free_dwg is the only other caller of dwg_free besides main.
   No accepted harness calls dwg_bmp, so this opens a new route into the
   region: decode -> thumbnail extraction -> dwg_free. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the 6-byte version magic plus a little payload. */
    if (size < 16)
        return 0;

    /* Build the variant container in the harness: force the pre-R13
       dialect by emitting a fixed "AC1010" magic, then splice the
       fuzz bytes behind it so the fuzzer owns everything downstream
       (handles, section pointers, thumbnail offsets). */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc (buflen + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[buflen] = '\0';

    /* Anchor the dialect selector. The reference harness only reaches the
       decoder when chain[0]=='A' && chain[1]=='C'; we pin the full magic so
       mutated inputs stay inside pre-R13 decode instead of drifting out. */
    memcpy (buf, "AC1010", 6);

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    /* Same bytes-to-API mapping as the reference harness: hand the raw
       (chain,size) to dwg_decode. */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: drive the decoded state through the thumbnail/BMP
       extraction public API before freeing. This is the call path
       bmp_free_dwg (dwgbmp.c) uses, exercising dwg->thumbnail and the
       handle-carrying object_ref entries through a different consumer
       than the header-vars free. dwg_bmp walks the picture section
       handles, and the returned pointer is owned by the library's
       thumbnail chain, which dwg_free later frees. */
    {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        /* Touch the result without taking ownership: the chain stays
           owned by dwg and will be freed by dwg_free below. We must not
           free(bmp) ourselves. */
        if (bmp && bmpsize)
          {
            volatile unsigned char sink = bmp[0];
            (void)sink;
          }
        (void)bmp;
    }

    /* Reach dwg_free along this new route: the thumbnail path has run,
       the object/object_ref tables are populated, and now the full
       teardown executes (dwg_free_object loop, header-vars free,
       object_ref free). On the fixed build this whole sequence runs and
       the fuzzer explores the BMP route; on the vulnerable build any
       aliased-handle double-free fires along whichever free site owns
       the duplicated pointer. */
    dwg_free (&dwg);

    free (buf);
    return 0;
}