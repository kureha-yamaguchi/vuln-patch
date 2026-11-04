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

/* H2: reach dwg_decode_header_variables via the R2004 path.
 *
 * Route:  dwg_decode  ->  decode_R2004  ->  read_2004_section_header
 *         ->  dwg_decode_header_variables  ->  bit_read_*  ->  bit_read_B
 *
 * dwg_decode() selects the decoder by the 6-byte version magic at the start
 * of dat->chain (dwg_version_hdr_type).  An "AC1018" magic selects R_2004 and
 * therefore decode_R2004, which is the sibling call-site named in H2 that the
 * R13 fix would not harden.
 *
 * We keep the reference harness's bytes-to-API mapping: the whole input is a
 * Bit_Chain's chain, passed straight into dwg_decode (no length prefix, no
 * re-encoding).  We only overwrite the first 6 bytes with a chosen R2004/R2007
 * family magic so the dispatch lands on the undertested path, while leaving
 * every other controlling field (section locator addresses/sizes, header
 * bitstream content, and the file length relative to section end) to the
 * fuzzer.  The PoC remains a valid seed: its first bytes are "AC1015" which we
 * nudge into the R2004 family.
 */

/* R2004/R2007-family magics, so decode falls into decode_R2004 (H2 route)
   and, for the SINCE(R_2010) branch, also decode_R2004. */
static const char *const magics[] = {
  "AC1018", /* R_2004 -> decode_R2004 */
  "AC1021", /* R_2007 -> decode_R2007 (sibling, kept for diversity) */
  "AC1024", /* R_2010 -> read_r2007_init + decode_R2004 */
  "AC1027", /* R_2013 -> decode_R2004 */
  "AC1032", /* R_2018 -> decode_R2004 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and chain[0]=='A', chain[1]=='C'
     per the reference harness's sniffing.  Need room for the 6-byte magic. */
  if (size < 58)
    return 0;

  /* Make our own writable copy so we can stamp the magic without mutating the
     const fuzzer buffer, and so bit readers that over-read by a byte (the very
     root cause under test) land in a freshly-sized heap allocation. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Carve one control byte (the last one, outside the header-locator region)
     to pick which R2004-family magic to force.  Give the fuzzer the whole
     range; just fold it into the table. */
  unsigned sel = buf[size - 1] % (sizeof (magics) / sizeof (magics[0]));
  memcpy (buf, magics[sel], 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode entry.  This walks:
       dwg_decode -> decode_R2004 -> read_2004_section_header
                  -> dwg_decode_header_variables -> bit_read_B
     which is the H2 sibling site: the same end-of-section assumption as the
     recorded R13/R2000 crash, reached through a different caller. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}