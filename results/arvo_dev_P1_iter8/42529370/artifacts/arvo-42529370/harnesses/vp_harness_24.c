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

/* H8: route dwg_decode -> decode_R2004 / decode_R2007 -> read_data_section.
 * These r2004/r2007 decoders are not exercised by any accepted harness.
 * We force the magic to AC1018 (R2004) or AC1021 (R2007) so the dispatcher
 * in dwg_decode never takes the PRE(R_13b1) preR13 path (the original crash)
 * nor the VERSIONS(R_13b1,R_2000) decode_R13_R2000 path (the unrelated
 * bit_read_B/BB header-variable overreads). The r2007 container's section
 * data_size / page sizes come straight from the fuzzer bytes. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 128)
    return 0;

  /* Build an in-memory copy we can rewrite the magic of, so the recorded
   * PoC (and all its mutations) are driven into the r2004/r2007 dialect
   * instead of the already-walked preR13 route. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Choose R2004 vs R2007 from a fuzzer byte so both decode_R2004 and
   * decode_R2007 (and thence read_data_section) are reachable. */
  if (data[0] & 1)
    memcpy (buf, "AC1021", 6); /* R_2007 -> decode_R2007 -> read_data_section */
  else
    memcpy (buf, "AC1018", 6); /* R_2004 -> decode_R2004 -> read_data_section */

  /* The r2004/r2007 file header lives right after the 6-byte magic.
   * We leave the bulk as fuzzer-owned so the section/page maps and the
   * per-section data_size values (which read_data_section trusts for its
   * calloc(max_decomp_size) and page-copy lengths) are driven by mutation.
   * To make the r2004 header checks not reject outright too early, keep the
   * version-dependent fields fuzzer controlled but ensure the fixed magic. */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Drive the r2004/r2007 decode. On the vulnerable build this reaches
   * decode_R2004/decode_R2007 -> read_sections_map/read_data_section where
   * section->data_size is only capped at 790Mb and page copy lengths are
   * unchecked against the real buffer — the same trusted-length-vs-buffer
   * assumption as the preR13 entities memcpy, but in a different dialect. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}