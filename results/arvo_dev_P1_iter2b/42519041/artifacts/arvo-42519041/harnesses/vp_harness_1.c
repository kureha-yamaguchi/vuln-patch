#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * Harness: most-direct route into bit_read_B via the DWG decode path.
 *
 * Root cause: during dwg_decode -> decode_R13_R2000 ->
 * dwg_decode_header_variables, the header.spec / header_variables.spec
 * readers pull individual bits/bytes out of dat->chain without the bounds
 * on dat->byte being guaranteed; bit_read_B dereferences
 * dat->chain[dat->byte] under a CHK_OVERFLOW that the PoC manages to walk
 * past (a 1-byte OOB READ in bit_read_B). Any input that drives the R13..R2000
 * decoder far enough that the header-variable spec reads past the end of the
 * buffer is a sibling of the recorded crash.
 *
 * The reference harness detects "AC" magic and calls dwg_decode(). We keep
 * that exact bytes->API mapping (the raw buffer, no re-encoding, no length
 * prefix) so the recorded PoC remains a valid seed, and we diverge by
 * (a) forcing the decode path even if mutation breaks the leading "AC" sniff
 * when the file still looks like a DWG, and (b) re-running the decode a
 * second time on a fresh Dwg_Data to exercise the re-entrant state-reset
 * logic in dwg_decode (which zeroes header_vars etc. each time).
 */

static int
run_decode (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  /* Same construction as llvmfuzz.c: chain points straight at the fuzz
     buffer, size is the fuzz size. No copy, no re-encode. */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive straight into the touched region: dwg_decode ->
     decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 1;
    }
  dwg_free (&dwg);
  return 0;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode itself bails below 58 bytes; keep its own guard but avoid
     pointless calls. */
  if (size < 2)
    return 0;

  /* ANCHOR: mimic the reference harness's dispatch. The PoC starts with
     "AC", so this is the path the recorded crash used. We also accept any
     buffer whose first two bytes are 'A','C' exactly as the reference does,
     so mutations of the PoC that keep the magic still reach the decoder. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      run_decode (data, size);

      /* EXPLORE: re-enter the decoder on a fresh Dwg_Data. dwg_decode
         resets its internal header_vars / section state each call; this
         probes whether a second pass over the same (possibly truncated /
         inconsistent) header reads out of bounds along the same spec path
         that bit_read_B services. */
      run_decode (data, size);
    }
  else
    {
      /* EXPLORE a sibling entry point: some mutations will drop the exact
         "AC" prefix. dwg_decode validates magic internally and will reject
         non-DWG buffers early, so this is safe and lets the fuzzer discover
         near-miss headers that still thread into decode_R13_R2000. */
      run_decode (data, size);
    }

  return 0;
}