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

/* H8: open a NEW route into the region via the R2004/R2007 container
 * decoders (decode_R2004 / decode_R2007 -> read_data_section), a parallel
 * unvalidated-length site in a different DWG dialect than the preR13 crash.
 *
 * The reference harness feeds (data,size) straight to dwg_decode when the
 * first two bytes are 'A','C'.  We keep that anchor mapping intact, then
 * ALSO build an AC1018/AC1021 variant by rewriting only the 6-byte magic so
 * dwg_decode dispatches into decode_R2004 / decode_R2007 instead of the
 * preR13 parser.  The fuzzer owns the section/page sizes that read_data_section
 * trusts (section->data_size, page decomp lengths), so mutations of the PoC
 * body drive that site. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects < 58 bytes */
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0; /* match the reference harness DWG-detection gate */

  /* ---- Anchor: exact reference-harness byte-to-API mapping ----
   * Pass the fuzzer buffer verbatim to dwg_decode, same as llvmfuzz.c.
   * This keeps the recorded PoC a valid seed for this harness. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    (void)dwg_decode (&dat, &dwg);
    dwg_free (&dwg);
  }

  /* ---- Explore: rewrite only the magic to an R2004/R2007 container ----
   * This routes dwg_decode -> decode_R2004 / decode_R2007 -> read_data_section,
   * a region subsystem no accepted harness has entered.  We derive the exact
   * dialect from one fuzz byte so libFuzzer can toggle between the two
   * r2004/r2007 implementations, and we leave the rest of the buffer (the
   * r2004 file header, section map and page sizes) fully fuzzer-controlled so
   * the unchecked section->data_size / page-copy length assumption in
   * read_data_section is exercised with attacker-chosen values. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (!copy)
      return 0;
    memcpy (copy, data, size);

    /* Select the container dialect from a byte the fuzzer can mutate.
     * AC1018 -> decode_R2004, AC1021 -> decode_R2007. */
    switch (data[size - 1] & 1)
      {
      case 0:
        memcpy (copy, "AC1018", 6); /* R_2004 */
        break;
      default:
        memcpy (copy, "AC1021", 6); /* R_2007 */
        break;
      }

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = copy;
      dat2.size = size;
      dat2.byte = 0;
      dat2.bit = 0;
      /* Drive the r2004/r2007 container parser.  decode_R2004/decode_R2007
       * will read the r2004 file header, build section/page maps, and call
       * read_data_section, which allocates calloc(section->data_size) and
       * copies pages into it trusting fuzzer-supplied lengths. */
      (void)dwg_decode (&dat2, &dwg2);
      dwg_free (&dwg2);
    }

    free (copy);
  }

  return 0;
}