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

/* H2: drive dwg_decode_header_variables via the R_2004 route:
 *   dwg_decode -> decode_R2004 -> read_2004_section_header -> dwg_decode_header_variables
 *
 * The reference harness maps (data,size) straight into a Bit_Chain and calls
 * dwg_decode when the first two bytes are 'A','C'. We keep that mapping, but
 * we build an R2004 container in-harness (magic "AC1018") so the library takes
 * the VERSION(R_2004) branch instead of the R13-R2000 branch the PoC used.
 *
 * The fuzzer owns the compressed section map and the section sizes, so it can
 * drive read_2004_section_header into dwg_decode_header_variables with an
 * undersized AcDb:Header section buffer -> unbounded bit reads in bit_read_B.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode rejects anything < 58 bytes outright; need room to carve too. */
  if (size < 128)
    return 0;

  /* Build the R2004 container.  The R2004 file header lives in the first
   * 0x80 bytes: magic at 0, then a maintenance/version area, then the
   * encrypted-ish header that decode_R2004_header consumes.  We stamp the
   * magic that selects the R_2004 dialect and splice the fuzz bytes into
   * everything after it, so the fuzzer controls the section map, the
   * section addresses/sizes and the header-vars bitstream.
   */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the R2004 magic "AC1018\0\0" so dwg_version_hdr_type -> R_2004 and
   * dwg_decode dispatches to decode_R2004.  Keep byte 7 = 0 (not "AC103-4").
   */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '1';
  buf[5] = '8';
  buf[6] = '\0';
  buf[7] = '\0';

  /* Leave bytes 8..end entirely fuzzer-controlled: the R2004 file-header
   * fields (version id, codepage, section-page-map address, section-map id,
   * section counts) and the subsequent (possibly undersized) section buffers
   * are all carved from the mutated input, so section sizes/addresses are NOT
   * clamped to safe values -- that is exactly the attacker-controlled state
   * that reaches the unbounded reads in dwg_decode_header_variables. */

  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor call: same bytes-to-API mapping as the reference harness, but now
   * entering through the R_2004 branch (new route into the region). */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* If decode succeeded enough, exercise a sibling public reader on the
       * resulting state -- dwg_bmp walks dwg->thumbnail which was populated
       * along this path; harmless on failure, extra coverage on success. */
      BITCODE_RL bmpsize = 0;
      (void) dwg_bmp (&dwg, &bmpsize);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}