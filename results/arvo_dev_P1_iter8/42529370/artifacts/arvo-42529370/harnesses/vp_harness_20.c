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

/* H8: drive the R2007 / R2004 compressed-section path into read_data_section.
 *
 * The accepted harnesses all take the preR13 (AC1006) route through
 * decode_preR13 -> decode_preR13_entities.  Here we rewrite the 6-byte
 * version magic of our own copy of the fuzz buffer to "AC1021" so that
 * dwg_decode dispatches to decode_R2007 (R_2007) instead, routing the same
 * mutated bytes into read_r2007_init / read_sections_map / read_data_section,
 * where section->data_size and page decomp sizes are fuzzer-owned and only
 * capped at 790Mb -- the same unvalidated-length-vs-buffer assumption as the
 * original preR13 entities overread, in a different dialect.
 *
 * We keep the reference harness's byte-to-API mapping: the whole (data,size)
 * buffer is handed to dwg_decode via a Bit_Chain with size == size, no length
 * prefix, no re-encoding.  Only the fixed 6-byte magic header is overwritten
 * so the library starts inside the right dialect.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails if dat->size < 58; the r2004/r2007 decoders need a
     substantial header.  Require enough bytes to exercise the map parsers. */
  if (size < 128)
    return 0;

  /* Own copy so we can set the magic without re-encoding the payload. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Force the R2007 dialect so dwg_decode -> decode_R2007 -> read_data_section.
     "AC1021" is the R_2007 version code. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '2';
  buf[5] = '1';

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Route into the r2007 decode path.  decode_R2007 calls read_r2007_init,
     read_sections_map, read_pages_map, and read_data_section, driving the
     fuzzer-controlled section data_size / page sizes. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Reached here only on a non-critical decode; nothing more to do, the
         interesting work (read_data_section allocations/copies) already ran. */
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}