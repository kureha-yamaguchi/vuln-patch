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

/* H8: drive dwg_decode into the R2004/R2007 container path
 * (decode_R2004 / decode_R2007 -> read_data_section), a sibling of the
 * preR13 unchecked-length overread. We force the AC1018/AC1021 magic so
 * the dispatcher takes the r2004/r2007 branch instead of the preR13
 * branch the accepted harnesses already cover. The fuzzer owns the
 * section-map / page-map / data_size bytes that read_data_section trusts.
 *
 * We deliberately do NOT drive the preR13 (AC1006/AC1009..) path here,
 * nor the R13-R2000 header-variable path (bit_read_B/BB overreads), so
 * crashes come from the r2004/r2007 section decode region.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_R2004 requires a reasonably sized file header; too small and
     dwg_decode / decode_R2004 bail before reaching read_data_section. */
  if (size < 128)
    return 0;

  /* Carve a selector byte so the fuzzer can pick between the two
     container dialects that reach read_data_section. */
  uint8_t sel = data[0];

  /* Build an in-memory copy we can rewrite the magic of, without
     touching the library-owned buffer. Keep the rest of the PoC bytes
     verbatim so mutations of the recorded seed still flow into the
     section/page/data_size fields read by read_data_section. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the magic to an AC1018 (R2004) or AC1021 (R2007) header so the
     dispatcher routes to decode_R2004 / decode_R2007 -> read_data_section.
     This is the fixed scaffold that puts the fuzzer inside the right
     dialect; everything after the 6-byte magic stays fuzzer-controlled. */
  if (sel & 1)
    memcpy (buf, "AC1021", 6); /* R2007 -> decode_R2007 */
  else
    memcpy (buf, "AC1018", 6); /* R2004 -> decode_R2004 */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  /* match reference harness: no special opts */

  /* Reference-harness byte-to-API mapping: the raw buffer and its size go
     straight to dwg_decode, with the magic guard already satisfied. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}