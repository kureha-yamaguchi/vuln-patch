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

/* Route into the R2004/R2007 compressed-section decoder (read_data_section),
 * a sibling of the preR13 entities overread (H8). decode_R2004 / decode_R2007
 * are reached only through dwg_decode when the magic is AC1018 / AC1021.
 *
 * Anchor: if the input already carries an AC-magic DWG, we hand the raw
 * (data,size) buffer to dwg_decode exactly as the reference harness does, so
 * the recorded PoC (AC1006...) still reaches its original crash site.
 *
 * Explore: we also build an R2004/R2007 container from the SAME fuzz bytes --
 * rewriting the 6-byte version magic to AC1018 or AC1021 -- and drive it
 * through dwg_decode. That forces execution into decode_R2004 / decode_R2007
 * and their section-map / read_data_section machinery, where section
 * data_size / page sizes are fuzzer-controlled and only loosely bounded. This
 * is a code path no accepted harness has walked.
 */

static void
run_decode (const unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len < 58)
    return;
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* Anchor path: preserve the reference harness byte-to-API mapping.
   * The recorded PoC starts with "AC" and must reach dwg_decode with the
   * raw buffer so its original crash reproduces as the fuzzer's first input. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      run_decode (data, size);
    }

  /* Exploration path: build an R2004/R2007 container from the same bytes.
   * We copy the input and rewrite the 6-byte magic so dwg_decode dispatches
   * into decode_R2004 (AC1018 / AC1024 / AC1027 / AC1032) or decode_R2007
   * (AC1021), driving the compressed-section reader read_data_section whose
   * section data_size / page sizes are only capped at 790Mb and never bounded
   * against the actual input buffer -- the same unchecked-length assumption as
   * the preR13 entities overread, in a different dialect.
   *
   * A selector byte chooses the dialect so the fuzzer can explore both the
   * R2004 and R2007 variants of this routine. */
  {
    unsigned char *copy = (unsigned char *)malloc (size + 1);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    copy[size] = '\0';

    /* Choose the version magic from a byte that is NOT the PoC's leading
     * magic region, so mutations of the PoC's body steer the dialect. */
    {
      unsigned sel = copy[size - 1] & 0x07;
      const char *magic;
      switch (sel)
        {
        case 0:
        case 1:
          magic = "AC1018"; /* -> decode_R2004 */
          break;
        case 2:
        case 3:
          magic = "AC1021"; /* -> decode_R2007 */
          break;
        case 4:
          magic = "AC1024"; /* -> decode_R2004 */
          break;
        case 5:
          magic = "AC1027"; /* -> decode_R2004 */
          break;
        case 6:
          magic = "AC1032"; /* -> decode_R2004 (>= R_2010 read_r2007_init) */
          break;
        default:
          magic = "AC1021"; /* -> decode_R2007 */
          break;
        }
      memcpy (copy, magic, 6);
    }

    run_decode (copy, size);
    free (copy);
  }

  return 0;
}