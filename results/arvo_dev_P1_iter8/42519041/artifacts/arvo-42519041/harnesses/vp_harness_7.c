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
 * H4: read_2004_section_header route.
 *
 * Anchor: feed (data,size) to dwg_decode() exactly as the reference harness
 * does, so the recorded R13-R2000 PoC still reaches bit_read_B via
 * decode_R13_R2000 -> dwg_decode_header_variables.
 *
 * Explore: force the R2004 dialect by rewriting the version magic at the
 * head of a private copy of the buffer to "AC1018" (R_2004). That steers
 * dwg_decode into decode_R2004 -> read_2004_section_header ->
 * dwg_decode_header_variables, a DIFFERENT entry branch into the same
 * unchecked bit readers. The fuzzer owns all the compressed/section bytes
 * after the magic, so the section locator / decompressed sizes it carves
 * can be smaller than the header variable list requires.
 *
 * We run the R2004 variant FIRST (so it is real work on the fixed build),
 * then run the original anchor path to preserve the PoC's byte->API mapping.
 *
 * We deliberately gate out the pre-R13 magics (AC1009 and below) on the
 * anchor path to avoid the unrelated dwg_free/decode_preR13 teardown bugs.
 */

static int preR13_magic (const uint8_t *b, size_t n)
{
  /* pre-R13 version codes we want to avoid: anything decoding below R_13.
     Known old magics begin "MC0.0" or "AC1.." with low numbers.
     AC1012=R13, AC1014=R14, AC1015=R2000, AC1018=R2004, AC1021=R2007,
     AC1024/27/32 = R2010+. Reject AC1009 and earlier, and non-AC. */
  if (n < 6)
    return 1;
  if (b[0] != 'A' || b[1] != 'C')
    return 1;
  /* Compare the 4-digit code. */
  if (memcmp (b + 2, "1012", 4) == 0) return 0; /* R13  */
  if (memcmp (b + 2, "1014", 4) == 0) return 0; /* R14  */
  if (memcmp (b + 2, "1015", 4) == 0) return 0; /* R2000 */
  if (memcmp (b + 2, "1018", 4) == 0) return 0; /* R2004 */
  if (memcmp (b + 2, "1021", 4) == 0) return 0; /* R2007 */
  if (memcmp (b + 2, "1024", 4) == 0) return 0; /* R2010 */
  if (memcmp (b + 2, "1027", 4) == 0) return 0; /* R2013 */
  if (memcmp (b + 2, "1032", 4) == 0) return 0; /* R2018 */
  /* Everything else (AC1009, AC1006, AC1004, MC..) is pre-R13 or unknown. */
  return 1;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects below 58 anyway */
    return 0;

  /* ---- Exploration first: R2004 dialect variant (H4) ------------------
   * Make a private copy and overwrite the 6-byte version magic with
   * "AC1018" so dwg_decode takes VERSION(R_2004) -> decode_R2004 ->
   * read_2004_section_header -> dwg_decode_header_variables.
   * The rest of the bytes (section map, page map, declared/decompressed
   * sizes) are whatever the fuzzer mutated — intentionally not clamped,
   * so an undersized AcDb:Header section can over-read the bit chain. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
        memcpy (copy, data, size);
        /* Only rewrite when the original was NOT already an R2004 file,
           so the fuzzer keeps a route to both; always emit the R2004
           magic here to anchor this branch. */
        memcpy (copy, "AC1018", 6);
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = copy;
        dat2.size = size;
        dat2.byte = 0;
        dat2.bit = 0;
        if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
          {
            /* decode succeeded far enough; nothing library-owned leaked. */
          }
        dwg_free (&dwg2);
        free (copy);
      }
  }

  /* ---- Anchor: original path, bytes fed exactly as reference harness.
   * Gate out pre-R13 magics so we don't trip the unrelated
   * decode_preR13 / dwg_free teardown defects. The recorded PoC is
   * "AC1015" (R2000), which passes this gate and reaches bit_read_B via
   * decode_R13_R2000 -> dwg_decode_header_variables. */
  if (!(size > 2 && data[0] == 'A' && data[1] == 'C'))
    return 0;
  if (preR13_magic (data, size))
    return 0;

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }
    dwg_free (&dwg);
  }

  return 0;
}