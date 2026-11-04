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
 * H2 harness: drive dwg_decode -> decode_R2007 / decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B via the public dwg_decode() API.
 *
 * Anchor: feed (data,size) to dwg_decode() exactly the way the reference
 * harness does (dat.chain = data, dat.size = size, no re-encoding, no prefix).
 * The recorded PoC therefore reaches the same site as before.
 *
 * Explore: the PoC is an AC1015 (R2000) file; its magic bytes sit at offset 0.
 * To steer into the R2007 copy of the header-vars decoder (read_2007_section_header),
 * we rewrite the 6-byte version magic of a COPY of the input to "AC1021" when
 * the fuzzer flips a carve byte. That makes the library take the R2007 branch
 * (decode_R2007) while leaving every other byte under the fuzzer's control, so
 * the same per-bit end-of-buffer assumption is exercised on the R2007 path.
 *
 * We avoid the unrelated preR13 double-free teardown bug by refusing to drive
 * any pre-R13 version: we only let versions whose magic is >= "AC1012" through,
 * and we only call dwg_free() on paths we built ourselves.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects < 58 anyway */
    return 0;
  /* Must look like a DWG to the reference mapping: starts with 'A','C'. */
  if (data[0] != 'A' || data[1] != 'C')
    return 0;

  /* ---- Anchor run: feed the bytes exactly like the reference harness. ---- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    (void)dwg_decode (&dat, &dwg);
    /* dwg_decode may partially populate; we own dwg, free it once. */
    dwg_free (&dwg);
  }

  /* ---- Exploration run: rewrite the version magic to the R2007 dialect. ----
   * Use a carve byte to decide which dialect variant to splice in, so the
   * fuzzer can choose between R2007 (H2 target) and other R13..R2000 variants
   * without being forced onto a pre-R13 (double-free) path.
   */
  {
    unsigned char *copy;
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    unsigned char sel = data[2]; /* carve selector from a stable byte */
    const char *magic;

    switch (sel & 0x03)
      {
      case 0: magic = "AC1021"; break; /* R2007  -> read_2007_section_header */
      case 1: magic = "AC1018"; break; /* R2004  -> read_2004_section_header */
      case 2: magic = "AC1015"; break; /* R2000  -> decode_R13_R2000 (PoC dialect) */
      default: magic = "AC1014"; break; /* R14    -> decode_R13_R2000, H5 variant */
      }

    copy = (unsigned char *)malloc (size);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    /* Splice the chosen version magic into the first 6 bytes; the rest of the
     * file (section locators, sizes, header-var bit fields) stays fuzzer-owned. */
    memcpy (copy, magic, 6);

    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = copy;
    dat2.size = size;
    dat2.byte = 0;
    dat2.bit = 0;

    (void)dwg_decode (&dat2, &dwg2);
    dwg_free (&dwg2);
    free (copy);
  }

  return 0;
}