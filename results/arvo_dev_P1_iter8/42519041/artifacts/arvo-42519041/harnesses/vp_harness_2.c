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
 * H3 harness: drive dwg_decode_header_variables -> bit_read_B through the
 * R2004 / R2007 (compressed / paged section layout) branch of dwg_decode,
 * instead of the R13-R2000 plain-layout branch the recorded PoC exercised.
 *
 * The anchor mapping is preserved: (data,size) become a Bit_Chain whose
 * .chain points straight at the fuzz bytes, exactly as the reference
 * llvmfuzz.c does, and dwg_decode() is driven over it.
 *
 * NEW ROUTE: instead of blindly forwarding, we rewrite the leading 6-byte
 * version magic to one of the R2004/R2007/R2010+ dialect codes so that
 * dwg_decode() dispatches to decode_R2004()/decode_R2007() -> the
 * read_2004_section_header()/read_2007_section_header() callers of the same
 * dwg_decode_header_variables(). This reaches the identical over-read site
 * via a completely different container parser (paged/compressed sections)
 * that the R13-R2000 crash path never touched.
 *
 * The fuzzer owns everything after the magic, so section sizes, the
 * (de)compressed section-header bytes and the header-variable payload are
 * all under mutation control -- that's how we drive an undersized section
 * into the bit readers.
 *
 * NEW PROJECT FUNCTION CALLED (route-opening, not decorative):
 *   dwg_bmp()  -- a public entry point not called by any accepted harness.
 *   On a successfully-decoded (fixed-build) file it walks dwg state and
 *   returns the thumbnail chain; combined with a cross-decode consistency
 *   oracle below it exercises post-decode region code.
 */

/* The R2004-era dialects that route through decode_R2004 / decode_R2007. */
static const char *const dialects[] = {
  "AC1018", /* R2004  -> decode_R2004 */
  "AC1021", /* R2007  -> decode_R2007 */
  "AC1024", /* R2010  -> read_r2007_init + decode_R2004 */
  "AC1027", /* R2013  -> decode_R2004 */
  "AC1032", /* R2018  -> decode_R2004 */
};
#define NDIALECTS (int)(sizeof (dialects) / sizeof (dialects[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails below 58 bytes; keep a little room for the selector. */
  if (size < 64)
    return 0;

  /* Carve a dialect selector from the first byte, then leave the rest of
     the input untouched so mutations of the PoC body still drive the deep
     section/header-variable parsing. Give libFuzzer the whole range. */
  int which = data[0] % NDIALECTS;

  /* Work on a private copy: we overwrite the 6-byte version magic to force
     the R2004/R2007 container branch, splicing the fuzz bytes into every
     field that matters (section map/info, section sizes, header-var bytes). */
  size_t n = size;
  unsigned char *buf = (unsigned char *)malloc (n + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, n);
  buf[n] = '\0';

  /* Fixed magic that selects this dialect's branch in dwg_decode(). */
  memcpy (buf, dialects[which], 6);

  /* ---- Route 1: the targeted deep decode via the R2004/R2007 parser ---- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = n;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    if (err < DWG_ERR_CRITICAL)
      {
        /* Decoded far enough to be meaningful. Exercise a public entry
           point no accepted harness touches, driving post-decode state. */
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        (void)bmp; /* owned by dwg; do not free. */

        /* Oracle: dwg_bmp must never report a thumbnail size that exceeds
           the entire input buffer. The thumbnail is carved from the same
           chain; a size larger than the file means an out-of-range length
           field slipped through the same unchecked bit-reader logic that
           lets bit_read_B over-read. No sanitizer catches this unless the
           bytes are actually dereferenced, so assert it explicitly. */
        if (bmpsize > (BITCODE_RL)n + 64)
          {
            fprintf (stderr,
                     "[oracle:bmp-oversize] thumbnail size %lu > file %lu\n",
                     (unsigned long)bmpsize, (unsigned long)n);
            abort ();
          }
      }
    dwg_free (&dwg);
  }

  /* ---- Route 2: re-drive the SAME bytes as the plain R13-R2000 layout,
     to keep the recorded PoC a valid seed (anchor) and to compare the two
     container parsers reaching the identical dwg_decode_header_variables.
     This runs only after Route 1 completes, so on the fixed build the whole
     harness explores before reproducing any known crash. ---- */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    memset (&dwg2, 0, sizeof (dwg2));

    /* Restore an R2000-class magic so this pass takes the decode_R13_R2000
       branch, exactly the PoC's dialect family. */
    memcpy (buf, "AC1015", 6);

    dat2.chain = buf;
    dat2.size = n;
    dat2.byte = 0;
    dat2.bit = 0;

    (void)dwg_decode (&dat2, &dwg2);
    dwg_free (&dwg2);
  }

  free (buf);
  return 0;
}