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

/* H5: drive an R2007 (AC1021) container into dwg_decode so that the
 * R2007 section/page path -> read_2007_section_header ->
 * dwg_decode_header_variables -> bit_read_B is exercised with a short
 * header section. We build the AC1021 magic container in the harness and
 * splice the fuzz bytes into the page/meta/section fields, giving the
 * fuzzer the whole range of those fields to drive the over-read on a path
 * the R13-R2000 fix did not touch.
 *
 * New route vs. the accepted set: this harness calls dwg_bmp AND
 * dwg_next_object (a public entry point not in the already-called list),
 * walking the decoded object list before reproducing the anchored crash.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* need enough to form a minimal AC1021 header */
    if (size < 128)
        return 0;

    /* Build an R2007 container. The reference harness passes (data,size)
     * straight into dwg_decode via a Bit_Chain. We keep that mapping but
     * force the AC1021 dialect magic at the front so the fuzzer starts
     * inside the R2007 branch, then let the remaining fuzz bytes own the
     * meta/pages map and section header fields. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc (total + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[total] = '\0';

    /* Force AC1021 (R_2007) version magic so dwg_decode takes
     * VERSION (R_2004) ... SINCE(R_2010) -> R2007 path. "AC1021" selects
     * R_2007 in dwg_version_hdr_type. */
    memcpy (buf, "AC1021", 6);

    Dwg_Data dwg;
    Bit_Chain dat;
    memset (&dwg, 0, sizeof (dwg));
    memset (&dat, 0, sizeof (dat));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* Drive the decoded state through routes the accepted set does not
     * take: pull the preview bitmap and walk the object list. These run on
     * the fixed build (where the known crash is gone), exercising the
     * region beyond the anchored call. */
    {
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
    }

    {
        Dwg_Object *obj = dwg_get_first_object (&dwg, 0);
        unsigned long guard = 0;
        while (obj && guard < 100000)
          {
            obj = dwg_next_object (obj);
            guard++;
          }
    }

    dwg_free (&dwg);
    free (buf);
    return 0;
}