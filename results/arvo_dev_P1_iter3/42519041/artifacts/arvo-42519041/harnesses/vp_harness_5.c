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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Need at least a DWG header; dwg_decode itself rejects < 58. */
  if (size < 58)
    return 0;

  /* Keep the reference harness's bytes->API mapping: the raw (data,size)
     buffer is handed straight to the bit chain with no re-encoding, so the
     recorded PoC stays a valid seed.  The R2000 magic in the PoC steers
     dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables, where
     the composite bit readers (bit_read_3B / bit_read_BLL / bit_read_BE)
     call bit_read_B several times after bit_advance_position.  A header
     variable of one of those 3B/BLL/BE types positioned at the very end of
     a truncated AcDb:Header section makes a later bit_read_B cross the
     buffer end even though the first CHK_OVERFLOW passed (H5). */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  memset (&dwg, 0, sizeof (dwg));

  /* Only drive the DWG binary path; let the whole byte range through so the
     fuzzer can mutate the section locator addresses/sizes and the header
     variable bitstream freely (do not clamp to "safe" values). */
  if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
    return 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: drive the decoded state through dwg_bmp, a public EXPORT
     entry point that no accepted harness calls.  On a fixed build (where
     the header-variables over-read is gone) the decode succeeds and this
     code actually runs, exercising dwg_bmp's own reads of the thumbnail
     chain against the same fuzzed input.  dwg_bmp walks the preview/
     thumbnail bit chain and returns a pointer + size; we consume both so a
     bogus (ptr,size) pair surfaces under the sanitizer, and we add an
     oracle for the obvious invariant. */
  {
    BITCODE_RL bmpsize = 0;
    unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);

    if (bmp && bmpsize)
      {
        /* Oracle: a non-NULL bmp with a reported size that exceeds the
           entire input file cannot describe real in-buffer data; any
           correct implementation must bound the thumbnail to the file. */
        if ((size_t)bmpsize > size)
          {
            fprintf (stderr,
                     "[oracle:bmp-size] dwg_bmp size %u > input %zu\n",
                     (unsigned)bmpsize, size);
            abort ();
          }
        /* Touch the first and last claimed bytes so an out-of-range
           (ptr,size) pair is caught by ASan rather than silently ignored. */
        volatile unsigned char sink = bmp[0];
        sink ^= bmp[bmpsize - 1];
        (void)sink;
      }
  }

  dwg_free (&dwg);
  return 0;
}