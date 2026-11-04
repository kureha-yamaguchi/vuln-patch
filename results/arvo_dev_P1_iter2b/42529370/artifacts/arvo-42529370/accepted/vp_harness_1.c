/*****************************************************************************/
/*  Sibling-bug harness for decode_preR13_entities heap-buffer-overflow      */
/*                                                                           */
/*  Root cause: decode_preR13 derives entity section start/end/size from     */
/*  header fields read out of the raw file (entities_start / dwg_size via    */
/*  header_vars), then decode_preR13_entities trusts those bounds and        */
/*  memcpy's `size` bytes out of dat->chain without validating that the      */
/*  range lies inside dat->size. Any pre-R13 DWG whose header advertises a   */
/*  section size/offset exceeding the actual buffer drives the same          */
/*  over-read. We reach it the most direct way: dwg_decode on an "AC1006"-   */
/*  style buffer, exactly as the reference harness maps bytes->API for DWG   */
/*  input.                                                                   */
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

  /* Need enough to pass dwg_decode's own minimum checks (>= 58) and the
     decode_preR13 "DWG too small" guard (dat->size < 0x1f0). We don't enforce
     those here — dwg_decode does — but a too-short buffer just returns early,
     so no point calling. Still let the library make the decision; just bail on
     trivially empty input. */
  if (size < 3)
    return 0;

  /* The vulnerable path is pre-R13 DWG. The reference harness only enters
     dwg_decode when the first two bytes are 'A','C'. Keep that mapping intact:
     pass (data,size) straight through as the DWG buffer, no re-encoding. The
     seed PoC begins with "AC1006" which selects the pre-R13 decoder. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Direct route into the crash region: dwg_decode -> decode_preR13 ->
     decode_preR13_entities -> memcpy. The header-derived entity section
     bounds are what the memcpy trusts; mutations of the PoC's header bytes
     (entities_start / dwg_size, blocks/extras sizes) explore sibling
     over-reads along the ENTITIES / BLOCKS / EXTRAS section paths. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  dwg_free (&dwg);
  return 0;
}