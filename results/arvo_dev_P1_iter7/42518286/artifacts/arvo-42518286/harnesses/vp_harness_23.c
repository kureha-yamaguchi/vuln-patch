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

/* dwg_bmp is the public thumbnail extraction API used by dwgbmp.c, whose
 * bmp_free_dwg wrapper reaches dwg_free along the same sequence we probe.
 * It is declared in dwg.h as:
 *   EXPORT unsigned char *dwg_bmp (const Dwg_Data *restrict dwg,
 *                                  BITCODE_RL *restrict size);
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *scaffold = NULL;
    size_t total;
    int decoded_ok = 0;

    /* Build the pre-R13 container in the harness: fixed "AC1010" magic so the
     * library takes the pre-R13 decode branch, then splice the fuzz bytes into
     * the fields that matter (handle values, thumbnail header, etc.). We do NOT
     * clamp the spliced bytes — the fuzzer owns the handle fields. */
    if (size < 6)
        return 0;

    /* 6-byte version magic, then the rest of the fuzz payload verbatim. If the
     * fuzzer already supplies "AC1010..." (the seed), overwriting the first 6
     * bytes with the same magic is a no-op and keeps the PoC valid. */
    total = size;
    scaffold = (unsigned char *)malloc (total + 1);
    if (!scaffold)
        return 0;
    memcpy (scaffold, data, size);
    scaffold[total] = '\0';

    /* Force the pre-R13 dialect so we land inside the right branch regardless
     * of how the fuzzer mutated the leading bytes. */
    memcpy (scaffold, "AC1010", 6);

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = scaffold;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    /* The reference harness only enters dwg_decode when chain[0..1]=="AC". We
     * guaranteed that above. */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (scaffold);
        return 0;
      }
    decoded_ok = 1;

    /* NEW ROUTE: drive the decoded state through the thumbnail/bmp extraction
     * public API before freeing. This is the route bmp_free_dwg takes in
     * dwgbmp.c: extract the embedded thumbnail bitmap, then dwg_free. Doing the
     * extraction first makes the thumbnail/object_ref state live work before the
     * free, so on a fixed build the whole path is exercised. */
    if (decoded_ok)
      {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        /* bmp points into dwg-owned memory (do not free it); just touch the
         * returned size so the call is not optimised away and so any bad
         * pointer deref in the extraction path surfaces. */
        if (bmp && bmpsize)
          {
            volatile unsigned char sink = bmp[0];
            (void)sink;
          }
        (void)bmp;
      }

    /* Final free: this is the dwg_free sequence that bmp_free_dwg wraps. The
     * aliased header-var / object_ref handlerefs are freed here. */
    dwg_free (&dwg);
    free (scaffold);
    return 0;
}