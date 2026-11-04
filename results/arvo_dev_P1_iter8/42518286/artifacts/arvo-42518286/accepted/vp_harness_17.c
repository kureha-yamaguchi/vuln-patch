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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 3)
      return 0;

    /* Keep the reference harness's byte-to-API mapping exactly for the PoC:
       feed (data, size) straight to dwg_decode as a DWG when it starts "AC". */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    memset (&dwg, 0, sizeof (dwg));

    /* Only drive DWG inputs (AC...) through the decoder, same gate as the
       reference harness. This is the anchor that replays the PoC path. */
    if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
      return 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        /* Error path: the internal dwg_free (from a failed
           dwg_add_handleref/dwg_new_ref) may already have torn down the
           document without NULLing its pointers. The outer dwg_free then
           double-frees. For R2013/R2018 (AC1027/AC1032) containers the
           acds segments/data are freed in dwg_free_acds -- H7 route.
           This second dwg_free is the sibling-exercising teardown. */
        dwg_free (&dwg);
        return 0;
      }

    /* Successful decode path. Exercise the full teardown, which unconditionally
       walks dwg_free_acds (and dwg_free_summaryinfo/appinfo/security). If the
       decoder followed an internal error-recovery that already freed acds
       without clearing it, this external dwg_free double-frees -- the H7 site. */
    dwg_free (&dwg);
    return 0;
}