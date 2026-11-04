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
 * H2: read_2004_section_header sibling of the header_variables.spec over-read.
 *
 * Route: dwg_decode  (magic "AC1018" => R_2004)
 *        -> decode_R2004 -> read_2004_section_header -> dwg_decode_header_variables
 *        -> bit_read_B(dat) runs dat->byte off the end of a truncated/short file.
 *
 * We force the R2004 (AC1018) dialect by splicing the fixed magic into the
 * head of the buffer, then hand the rest of the fuzz bytes straight to the
 * decoder.  The fuzzer owns the 2004-file-header, section map offsets/sizes,
 * and header-vars bytes — exactly the controlling fields named in the brief.
 *
 * We do NOT clamp those fields: libFuzzer mutates the PoC seed and drives the
 * R2004 section-map container into dwg_decode_header_variables along a path the
 * R13 fix may not have hardened.
 */

/* AC1018 == R_2004 version header code. 6 bytes of magic. */
static const char R2004_MAGIC[6] = { 'A', 'C', '1', '0', '1', '8' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;

  /* dwg_decode bails if size < 58; give it enough room to reach the decoder. */
  if (size < 64)
    return 0;

  /* Build the R2004 container in-memory: fixed magic then fuzzer-owned body.
     We own the first 6 bytes (the version selector); everything after is the
     fuzzer's to mutate — the 2004 header, the section map addresses/sizes and
     the header-variables bit stream that read_2004_section_header parses. */
  buflen = size;
  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  /* Overwrite only the magic selector; keep the rest of the PoC/fuzz bytes as-is
     so the recorded seed stays valid and mutations flow into the real fields. */
  memcpy (buf, R2004_MAGIC, sizeof (R2004_MAGIC));
  buf[buflen] = '\0'; /* harmless NUL guard, not relied on by the DWG path */

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode API down the R2004 path. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}