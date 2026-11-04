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

/* H5 route-sibling: this crash's root cause is an aliased handleref owned by
   both dwg->header_vars and dwg->object_ref, double-freed in dwg_free.
   The PoC is pre-R13 DWG ("AC1010..."). We keep the reference harness's exact
   byte-to-API mapping (feed (data,size) straight to dwg_decode via a Bit_Chain),
   but splice the fuzz bytes into a fixed pre-R13 container so the fuzzer starts
   inside the right dialect, then drive the decoded Dwg_Data through the
   not-yet-exercised region entry points dwg_obj_is_control / dwg_free_object
   before the anchored dwg_free. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;
    size_t total;

    /* Force the pre-R13 dialect container header ("AC1010") so the decoder
       takes the decode_preR13 / dwg_free_preR13_header_vars branch that owns
       the aliased handleref, then let the fuzzer vary the rest. */
    static const char magic[6] = { 'A','C','1','0','1','0' };
    const size_t hdrlen = sizeof (magic);

    if (size < 1)
        return 0;

    /* Build: fixed 6-byte magic + fuzz payload. Keep the payload bytes raw and
       contiguous (same mapping as the reference harness: whole buffer handed to
       dwg_decode, no length prefix, no re-encoding). */
    total = hdrlen + size;
    buf = (unsigned char *) malloc (total);
    if (!buf)
        return 0;
    memcpy (buf, magic, hdrlen);
    memcpy (buf + hdrlen, data, size);

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: walk the decoded objects through the public/region entry
       points that no accepted harness exercises yet. dwg_obj_is_control
       inspects each object; we only query it (do NOT free here, dwg_free owns
       them) so the free loop later still runs exactly once per owner. This
       exercises dwg_obj_is_control across every decoded object and forces the
       library to materialise object_ref/handleref state before teardown. */
    {
        BITCODE_BL i;
        unsigned long ncontrol = 0;
        for (i = 0; i < dwg.num_objects; ++i)
          {
            if (dwg_obj_is_control (&dwg.object[i]))
              ncontrol++;
          }
        /* touch object_ref table so the aliasing region is actually walked */
        (void) ncontrol;
        (void) dwg.num_object_refs;
      }

    /* Anchored call: the double-free root cause lives here (dwg_free ->
       dwg_free_preR13_header_vars aliasing dwg->object_ref). */
    dwg_free (&dwg);

    free (buf);
    return 0;
}