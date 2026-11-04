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

/* Build an R2004/R2007 (AC1018/AC1021) container so dwg_decode dispatches to
 * decode_R2004 / decode_R2007 -> read_R2004_section_map / read_data_section,
 * the parallel site H8 whose trusted section data_size / page sizes are never
 * bounded against the real buffer.  The fuzzer owns the section/page size
 * fields and the overall payload, so mutations of the recorded preR13 PoC can
 * drift its magic to AC1018/AC1021 and start exploring this dialect from the
 * r2004 file-header parser onward. */

static inline uint32_t rd32(const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 32)
    return 0;

  /* Steer AWAY from the R13..R2000 header-variable parser (decode_R13_R2000),
     which produces unrelated bit_read_B / bit_read_BB overreads.  We only ever
     emit AC1018 or AC1021 magic, so dwg_decode takes the R2004/R2007 branch. */

  /* Minimum sane container size for the r2004 file header region. */
  size_t buflen = size < 0x200 ? 0x200 : size;
  uint8_t *buf = (uint8_t *)calloc (1, buflen + 1);
  if (!buf)
    return 0;

  /* Copy fuzz payload in; the tail becomes compressed/section data. */
  memcpy (buf, data, size);

  /* --- Fixed container magic: choose R2004 vs R2007 from one fuzz byte. --- */
  /* "AC1018" -> R_2004 ; "AC1021" -> R_2007. Both route to the r2007/r2004
     section-map + read_data_section family, never to decode_R13_R2000. */
  if (data[0] & 1)
    memcpy (buf, "AC1021", 6); /* R_2007 -> decode_R2007 */
  else
    memcpy (buf, "AC1018", 6); /* R_2004 -> decode_R2004 */

  /* Bytes 6..0x0B: 5 unused bytes + maintenance release version byte.
     Leave the maintenance byte alone but keep the 6-byte codepage area sane. */
  buf[6] = 0x00;
  buf[7] = 0x00;
  buf[8] = 0x00;
  buf[9] = 0x00;
  buf[10] = 0x00;
  buf[11] = 0x03; /* ACADMAINTVER-ish, harmless nonzero */

  /* dwg_version requires dat->size >= 58 at minimum; buflen >= 0x200. */

  /* The R2004 file header lives around offset 0x80 (section locator / crypt).
     Carve the controlling length fields straight from the fuzz input so the
     fuzzer owns section->data_size and page decomp sizes that read_data_section
     later trusts.  We splice them at the well-known r2004 header offsets. */

  /* offset 0x0D..0x13 preview/security address region is version dependent;
     we instead let the library parse whatever fuzz bytes land there.  The
     important unchecked fields (data_size, decomp sizes, page counts) are
     deep in the encrypted/compressed r2004 header which the fuzzer mutates
     through the raw tail we already copied. */

  /* To maximise reaching read_data_section with an oversized data_size, poke
     the 0x80-region dwords (r2004 section map / info) with fuzzer bytes from
     the end of the input, giving libFuzzer direct ownership of them. */
  if (size >= 48)
    {
      uint32_t a = rd32 (data + size - 16);
      uint32_t b = rd32 (data + size - 12);
      uint32_t c = rd32 (data + size - 8);
      uint32_t d = rd32 (data + size - 4);
      if (0x80 + 16 < buflen)
        {
          /* section count / page count / data_size-ish header dwords */
          memcpy (buf + 0x80, &a, 4);
          memcpy (buf + 0x84, &b, 4);
          memcpy (buf + 0x88, &c, 4);
          memcpy (buf + 0x8C, &d, 4);
        }
      if (0x100 + 4 < buflen)
        {
          /* another candidate section info / data_size slot */
          memcpy (buf + 0x100, &c, 4);
          memcpy (buf + 0x104, &d, 4);
        }
    }

  /* --- Drive the new route: dwg_decode on the R2004/R2007 container. --- */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* This enters dwg_decode -> decode_R2004 / decode_R2007 ->
     read_R2004_section_map / read_sections_map / read_data_section, the H8
     parallel site, which earlier harnesses in this set never reached. */
  (void)dwg_decode (&dat, &dwg);
  dwg_free (&dwg);

  free (buf);
  return 0;
}