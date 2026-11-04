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

/* H4: bit_read_3B overrun via R2010+/R2004 object decode.
 *
 * Route: dwg_decode -> (SINCE R_2010) read_r2007_init + decode_R2004
 *        -> read_2004_section_header / dwg_decode_add_object
 *        -> entity/object spec 3B field -> bit_read_3B -> bit_read_B
 *
 * We take the recorded PoC's bytes-to-API mapping (pass (data,size)
 * straight to dwg_decode via an in-memory Bit_Chain, no re-encoding),
 * but we force the R2010+ dialect by rewriting the 6-byte version
 * magic to an AC1024 / AC1027 container selected from a carved fuzz
 * byte. That makes dwg_decode take the decode_R2004 branch instead of
 * decode_R13_R2000, opening a route to the 3B object-stream readers
 * that no accepted harness has exercised.
 */

/* R2010+ version magics taken by decode.c's SINCE(R_2010) branch. */
static const char *const magics[] = {
  "AC1024", /* R2010 */
  "AC1027", /* R2013 */
  "AC1032", /* R2018 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails out below 58 bytes; keep room for magic+selector. */
  if (size < 64)
    return 0;

  /* Carve a dialect selector from the first fuzz byte, give libFuzzer
     the whole range by not clamping it to one value. */
  unsigned sel = data[0] % (sizeof (magics) / sizeof (magics[0]));

  /* Copy the input so we can rewrite the version magic without
     mutating the fuzzer-owned buffer. We keep every other byte exactly
     as the fuzzer produced it, so the carved object/section fields
     (addresses, bitsizes, 3B prefixes) stay fully under its control. */
  unsigned char *buf = (unsigned char *) malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Force the R2010+ container branch. The reference harness only ever
     drove AC1015 (R2000). Overwriting the 6-byte magic routes dwg_decode
     into decode_R2004, read_r2007_init and the 3B object readers. */
  memcpy (buf, magics[sel], 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same bytes-to-API mapping as the reference target: hand the whole
     buffer to the real decoder. On the R2010+ path this reaches
     bit_read_3B via dwg_decode_add_object's object specs. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Decode produced something usable; exercise the resolved object
         vector lightly through a public accessor to drive more of the
         object stream (still the same region, extra 3B/BT reads). */
      if (dwg.num_objects && dwg.object)
        {
          BITCODE_RL bmpsize = 0;
          (void) dwg_bmp (&dwg, &bmpsize);
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}