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

/*
 * Sibling-bug harness for the heap-buffer-overflow in bit_read_B
 * (src/bits.c:154), reached via:
 *   dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B
 *
 * ROOT CAUSE: the header-variables spec decoder keeps reading bits
 * (bit_read_B and the other bit_read_* primitives) from the section without
 * re-validating dat->byte against dat->size. When the crafted header locator
 * records point the decoder into/near the end of the buffer, the per-bit
 * CHK_OVERFLOW in bit_read_B lets a read of the final byte slip through,
 * yielding a 1-byte OOB READ.
 *
 * A sibling is any other input that drives the same R13-R2000 decode path
 * to the same unchecked bit read. We keep the reference harness's exact
 * bytes->API mapping: a DWG magic-prefixed buffer passed straight to
 * dwg_decode via dat.chain/dat.size. The fuzzer mutates the PoC around that
 * anchor, exercising different section layouts, sizes and addresses.
 */

extern int dwg_decode (Bit_Chain *restrict dat, Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode requires at least 58 bytes and an "AC" magic to proceed;
     the reference harness only enters dwg_decode when chain[0..1]=='A','C'. */
  if (size < 58)
    return 0;

  /* ANCHOR: same bytes->API mapping as the reference harness. The PoC starts
     with "AC1015" which selects the R13-R2000 path (decode_R13_R2000). We do
     NOT re-encode; dat.chain points directly at the fuzz buffer. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* dwg_decode treats dat->chain as read-only up to dat->size; we copy so that
     ASAN's redzone sits exactly after the logical end of the buffer, making
     the 1-byte OOB in bit_read_B detectable regardless of libFuzzer's own
     allocation padding. */
  unsigned char *copy = (unsigned char *)malloc (size);
  if (!copy)
    return 0;
  memcpy (copy, data, size);

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = copy;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode path into the under-fuzzed R13-R2000
     header-variables region (dwg_decode -> decode_R13_R2000 ->
     dwg_decode_header_variables -> bit_read_B). */
  int error = dwg_decode (&dat, &dwg);

  /* EXPLORE: if the decode did not critically fail, poke a couple of other
     public entry points that re-walk the decoded state through further
     bit_read_* / resolve paths, varying the call path into the same region. */
  if (error < DWG_ERR_CRITICAL)
    {
      BITCODE_RL bmpsize = 0;
      (void)dwg_bmp (&dwg, &bmpsize);
    }

  dwg_free (&dwg);
  free (copy);
  return 0;
}