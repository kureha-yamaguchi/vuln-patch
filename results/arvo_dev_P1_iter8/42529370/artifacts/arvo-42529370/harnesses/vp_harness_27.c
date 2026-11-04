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

/* H8: read_data_section in src/decode_r2007.c.
 *
 * Route: build an R2004/R2007 container (AC1018 / AC1021 magic) so that
 * dwg_decode dispatches into decode_R2004 / decode_R2007 -> read_sections_map
 * -> read_data_section, a code path NOT exercised by the preR13 harnesses.
 *
 * read_data_section trusts section->data_size (capped only at 790Mb) and the
 * per-page decomp sizes against the actual buffer; the same
 * unvalidated-length-vs-buffer assumption as the original preR13 crash, in a
 * different file format.  The fuzzer owns the whole r2004 container body here,
 * so data_size / page sizes are fuzzer-controlled.
 *
 * We force the magic to an R2004/R2007 selector so the dispatcher never takes
 * the preR13 branch — this guarantees a different route into the region and
 * steers away from both the already-found preR13 memcpy crash and the
 * unrelated decode_R13_R2000 header-variable bit_read_B/BB bugs.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires >= 58 bytes and strncpy of 6 magic bytes. */
  if (size < 128)
    return 0;

  /* Carve a selector byte to alternate between R2004 and R2007 containers,
     giving the fuzzer two distinct dispatch targets (decode_R2004 vs
     decode_R2007), both new to this set. */
  unsigned char sel = data[0];

  /* Build an in-memory buffer: fixed magic + fuzzer-owned container body.
     We splice the fuzz bytes after the version magic so libFuzzer mutations
     drive the r2004 section/page maps (incl. section->data_size and page
     decomp sizes read by read_data_section). */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Overwrite the 6-byte version magic to force the R2004 / R2007 branch of
     dwg_decode.  AC1018 => R_2004 => decode_R2004.  AC1021 => R_2007 =>
     decode_R2007.  This is the whole point: a dialect/parser stage the
     accepted harnesses never enter. */
  if (sel & 1)
    memcpy (buf, "AC1021", 6); /* R_2007 -> decode_R2007 */
  else
    memcpy (buf, "AC1018", 6); /* R_2004 -> decode_R2004 */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Public entry point.  dwg_decode routes magic AC1018/AC1021 into
     decode_R2004 / decode_R2007, which parse the r2004 file header, section
     map and pages map and eventually call read_data_section with a
     fuzzer-controlled section->data_size and page sizes. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}