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

/* Route into the R2004/R2007 compressed-section path (read_data_section,
 * decode_R2004, decode_R2007, read_r2007_init) which no accepted harness
 * reaches.  We rebuild the container magic so dwg_decode's version dispatch
 * selects the R2004/R2007 branch instead of the preR13 branch that the raw
 * PoC (AC1006) takes.  The fuzzer owns the section/page size fields through
 * the spliced body, so section->data_size and page decomp sizes are driven
 * by the input exactly as the root cause requires. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode bails if < 58 bytes; keep a sane minimum. */
  if (size < 64)
    return 0;

  /* First fuzz byte selects which R2004+ dialect we force the container into.
     This is the only prefix we consume; the rest of the body is passed to the
     decoder untouched so that mutations of the PoC drive the new parser. */
  uint8_t sel = data[0];

  /* Copy the whole input so we can overwrite the 6-byte magic in place.
     The body after the magic (including all section/page size fields the
     R2004/R2007 map parser reads) stays fuzzer-controlled. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Force an R2004-family magic so dwg_decode dispatches to decode_R2004 /
     decode_R2007 / read_r2007_init rather than decode_preR13. */
  const char *magic;
  switch (sel & 3)
    {
    case 0:
      magic = "AC1018"; /* R_2004 -> decode_R2004 */
      break;
    case 1:
      magic = "AC1021"; /* R_2007 -> decode_R2007 */
      break;
    case 2:
      magic = "AC1024"; /* R_2010 -> read_r2007_init + decode_R2004 */
      break;
    default:
      magic = "AC1027"; /* R_2013 -> read_r2007_init + decode_R2004 */
      break;
    }
  memcpy (buf, magic, 6);

  /* Splice a couple of fuzzer-chosen bytes into early header offset fields so
     the R2004 section-map / page-map pointers land on fuzzer-controlled data
     (these feed section->data_size and page copy lengths in read_data_section
     and read_2004_compressed_section). We take them explicitly from the input
     and give the fuzzer the whole range -- no clamping to "safe" values. */
  if (size > 0x24)
    {
      /* header seeker/offset region around 0x0d..0x18 in the r2004 header */
      buf[0x0d] = data[1];
      buf[0x0e] = data[2];
      buf[0x0f] = data[3];
      buf[0x13] = data[4];
      buf[0x14] = data[5];
      buf[0x15] = data[6];
    }

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Drive the rebuilt R2004/R2007 container through the real decoder.  On the
     vulnerable build this exercises read_data_section's unchecked
     section->data_size vs page copy-length assumption -- the same
     trusted-length-vs-buffer root cause as the preR13 crash, but on the
     r2007 compressed-section path (a distinct innermost frame / route). */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* decode succeeded far enough; nothing further to drive here. */
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}