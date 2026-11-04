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
 * H4: bit_read_3B -> bit_read_B over-read at end of an R2010+/R2013 object
 * stream.
 *
 * Route: dwg_decode -> (SINCE R_2010) decode_R2004 -> object decoding ->
 * entity spec 3B field -> bit_read_3B -> bit_read_B, which hits the same
 * CHK_OVERFLOW guard that lets dat->byte == dat->size slip through.
 *
 * Anchor: we keep the reference harness's byte-to-API mapping exactly for
 * the main input: we hand (data,size) to dwg_decode via a Bit_Chain whose
 * chain points at the fuzz bytes, size == size, offset 0.  So the recorded
 * AC1015 PoC still drives straight into decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B.
 *
 * Explore: before that anchored call, when the fuzzer mutates the first
 * bytes into an R2010+ version magic (AC1024 / AC1027), dwg_decode takes
 * the SINCE(R_2010) branch into decode_R2004, giving the fuzzer a route
 * into the 3B-field object readers that the R13 path's reads never touch.
 * We splice a fixed R2010 version magic into a scratch copy and run a
 * second decode so both dialects get exercised from the same mutated bytes.
 *
 * We steer away from the pre-R13 (R11) teardown double-free: we never emit
 * an "AC1.." pre-R13 magic ourselves, and we reject inputs whose detected
 * version is older than R_13 before letting them through the second path.
 */

static int lib_inited = 0;

/* Decode once over an exact copy of the fuzz bytes (reference mapping). */
static void
decode_bytes (const uint8_t *buf, size_t n)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (n < 58)
    return;
  /* Must look like a DWG to the reference harness' format detector. */
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = n;
  dat.byte = 0;
  dat.bit = 0;

  /* Guard against the pre-R13 (R11) branch whose teardown double-frees;
     only let R13+ magics through this path. */
  {
    char magic[8];
    Dwg_Version_Type v;
    memset (magic, 0, sizeof (magic));
    memcpy (magic, buf, 6);
    v = dwg_version_hdr_type (magic);
    if (v && v < R_13)
      return;
  }

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (!lib_inited)
    {
      /* Nothing stateful required; keep init cheap and one-shot. */
      lib_inited = 1;
    }

  if (size < 58)
    return 0;

  /* ---- EXPLORE first: drive the SAME mutated bytes into the R2010+
     (AC1024/AC1027) container so the object decoder's 3B fields run,
     opening the bit_read_3B -> bit_read_B route. We build the container
     IN the harness by splicing a fixed R2010-family magic over a scratch
     copy of the fuzz bytes; the fuzzer owns everything after the magic. */
  {
    uint8_t *copy = (uint8_t *)malloc (size);
    if (copy)
      {
        memcpy (copy, data, size);
        /* Pick AC1024 (R2010) or AC1027 (R2013) from a carved selector
           byte so the fuzzer can reach both SINCE(R_2010) variants. */
        memcpy (copy, "AC102", 5);
        copy[5] = (data[0] & 1) ? '7' : '4'; /* AC1027 or AC1024 */
        /* Byte 6 is typically a NUL/space separator in the real magic. */
        copy[6] = '\0';
        decode_bytes (copy, size);
        free (copy);
      }
  }

  /* ---- ANCHOR: feed the untouched (data,size) to dwg_decode exactly as
     the reference harness does, so the recorded AC1015 PoC reproduces its
     bit_read_B over-read via decode_R13_R2000/header_variables. */
  decode_bytes (data, size);

  return 0;
}