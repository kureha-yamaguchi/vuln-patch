/*****************************************************************************/
/*  LibreDWG fuzz harness: direct route into dwg_free via dwg_decode         */
/*  Targets the double-free root cause reachable from decode_preR13 ->       */
/*  dwg_free -> dwg_free_preR13_header_vars (shared/duplicated handleref     */
/*  pointers freed more than once).                                          */
/*****************************************************************************/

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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference harness's byte->API mapping exactly: the PoC is a
     DWG magic ("AC1010...") fed directly as the bit chain to dwg_decode.
     This is the anchor the recorded PoC was shaped for. */
  if (size < 3)
    return 0;

  /* Only drive the DWG decode path (the one that reaches decode_preR13
     -> dwg_add_Document -> dwg_new_ref). The PoC starts with 'A','C'. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* dwg_decode parses the (possibly pre-R13) header, populating the
     object_ref array and the preR13 header_vars handlerefs that are the
     locus of the duplicate-pointer double-free. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Even on critical failure the reference harness frees; this is the
         crash-frame path we want to exercise. */
      dwg_free (&dwg);
      return 0;
    }

  /* Success path: drive dwg_free along the non-error route into
     dwg_free_preR13_header_vars for the same parsed state. This is the
     direct route through the patched region. */
  dwg_free (&dwg);

  return 0;
}