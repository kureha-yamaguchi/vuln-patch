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
 * H2: bit_read_BLL sibling of the bit_read_B heap-overflow.
 *
 * Route:
 *   dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables
 *     -> a BLL-typed header variable -> bit_read_BLL -> bit_read_B
 *
 * bit_read_BLL reads a small "length" (bits) prefix and then loops calling
 * bit_read_B that many times.  The loop trusts the embedded length and keeps
 * reading past end of buffer, reproducing the same byte==size off-by-one
 * over-read that the PoC hit in bit_read_B directly.
 *
 * Anchor: same bytes-to-API mapping as the reference harness: we hand
 * (data,size) straight to dwg_decode() via a Bit_Chain.  The PoC is an R2000
 * (AC1015) file, so to keep it a valid seed we DO NOT re-encode: we pass the
 * fuzz bytes verbatim as the DWG chain.  The fixed magic/version prefix that
 * selects the R13-R2000 branch is already carried by the PoC's own first
 * bytes; mutations that keep "AC10" will still enter decode_R13_R2000.
 *
 * To make sure the fuzzer explores the R13-R2000 dialect even when its
 * mutations wander off the magic, we optionally patch the leading version
 * magic back to "AC1015" (R2000) using a carve byte, so the branch is sticky.
 * The fuzzer still owns the header-vars region bytes (where the BLL field and
 * its length nibble live) and the overall length (dat->size), which are the
 * controlling fields per the root-cause statement.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails below 58 bytes; need a real header + section locator. */
  if (size < 64)
    return 0;

  /* The reference harness only enters dwg_decode when chain[0]=='A' &&
     chain[1]=='C'.  Keep that mapping.  We build a working copy so we can,
     when the fuzzer's mutations drift, force the R2000 magic back on to keep
     the R13-R2000 branch selected (the dialect this harness is assigned). */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Carve a control byte from the tail (does not disturb the header region
     the PoC shaped).  If its low bit is set, pin the R2000 magic so the
     decoder enters decode_R13_R2000 even when the leading bytes mutated. */
  if (buf[size - 1] & 1)
    {
      static const unsigned char magic[6] = { 'A','C','1','0','1','5' };
      memcpy (buf, magic, 6);
    }

  /* Must still look like a DWG to take the dwg_decode path. */
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    {
      free (buf);
      return 0;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode path.  This walks
     decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_BLL ->
     bit_read_B over a buffer whose header-vars region (and total length) the
     fuzzer controls, so a BLL length prefix near EOF over-reads. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}