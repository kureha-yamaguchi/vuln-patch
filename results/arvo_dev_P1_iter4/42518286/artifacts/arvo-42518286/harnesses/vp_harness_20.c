#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * H5: decode_preR13 route.
 *
 * Anchor: feed the raw (data,size) buffer to dwg_decode exactly as the
 * reference harness does for the 'AC' magic path, so the recorded PoC
 * ('AC1010 ....') takes the preR13 decode route and populates the aliased
 * header-var handrefs / object_ref array.
 *
 * New route: before the final dwg_free (the double-free site), drive the
 * decoded dwg through a different public entry point that no accepted
 * harness touches -- dwg_bmp() -- which walks the preR13 object graph
 * (thumbnail/BMP extraction) and exercises object/ref consistency on the
 * partially decoded state. This opens a route into the region distinct from
 * the generic decode->encode->free path of the reference harness.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Must look like a DWG to hit the AC-magic preR13 decode branch. */
    if (size < 6)
        return 0;

    /* Build the variant container: force the preR13 'AC1010' magic so the
       library takes dwg->header.version < R_13 branch, and splice the
       fuzzer-controlled tail (the handle/sentinel fields) behind it. */
    unsigned char *buf = (unsigned char *)malloc (size);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    /* Pin the magic to the preR13 dialect (AC1010 => R_11). The fuzzer still
       owns every byte from offset 6 onward (the 0xffffffff handle sentinels
       and the rest of the header vars). */
    memcpy (buf, "AC1010", 6);

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: public BMP/thumbnail extraction over the decoded preR13
       graph. dwg_bmp takes (dwg*, size*) in this checkout. We do not free
       anything it returns -- the chain is owned by dwg. */
    {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        (void)bmp;
        (void)bmpsize;
    }

    /* Also probe the preR13 version accessor on the decoded state. */
    {
        unsigned int ver = (unsigned int)dwg.header.version;
        (void)ver;
    }

    /* Finally reach the crash-frame cleanup: dwg_free walks the object_ref
       loop and the preR13 header-var free, the double-free site. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}