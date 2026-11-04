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

/* Open a NEW route: steer dwg_decode into the R2004/R2007 container path
 * (decode_R2004 / decode_R2007 / read_r2007_init -> read_data_section),
 * which no accepted harness exercises. H8: read_data_section trusts
 * section->data_size (only capped at 790Mb) when sizing/copying pages,
 * the same unvalidated-length-vs-buffer assumption as the preR13 memcpy.
 *
 * We keep the reference harness's byte-to-API mapping for the anchor:
 * raw (data,size) handed to dwg_decode through a Bit_Chain, no prefix
 * consumed, no re-encoding. The PoC (AC1006...) still decodes verbatim
 * so the seed anchors. A carved selector then also drives a COPY of the
 * same bytes with an overlaid R2004/R2007 magic into the new route.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* ---- New route first: R2004/R2007 container path. -------------------
   * Build a copy of the fuzzer's bytes and overlay a fixed AC1018/AC1021
   * magic so dwg_decode routes into decode_R2004 / decode_R2007 ->
   * read_r2007_init / read_data_section. The section/page map fields that
   * feed section->data_size live deeper in the buffer and are fully
   * fuzzer-owned via the copied payload, so libFuzzer's mutations of the
   * PoC vary the controlling length fields. We never emit AC1012..AC1015,
   * to avoid the unrelated R13-R2000 header-variable overreads.          */
  {
    uint8_t *copy = (uint8_t *)malloc (size);
    if (copy)
      {
        Dwg_Data dwg;
        Bit_Chain dat;

        memcpy (copy, data, size);

        /* Pick the container dialect from a carved selector byte, but
         * keep the remaining bytes identical so the stream shape is the
         * fuzzer's. Only R2004 (AC1018) and R2007 (AC1021) are chosen. */
        if ((copy[21] & 1) == 0)
          memcpy (copy, "AC1018", 6); /* -> decode_R2004 */
        else
          memcpy (copy, "AC1021", 6); /* -> decode_R2007 (read_r2007_init) */

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = copy;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        dat.opts = 0;
        dat.version = R_INVALID;
        dat.from_version = R_INVALID;
        dat.fh = NULL;

        (void)dwg_decode (&dat, &dwg);
        dwg_free (&dwg);
        free (copy);
      }
  }

  /* ---- Anchor: feed the PoC bytes to the API exactly as the reference
   * harness does, so the recorded AC1006 PoC still reaches the preR13
   * entities decode verbatim. ------------------------------------------ */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg2;
      Bit_Chain dat2;

      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = (unsigned char *)data;
      dat2.size = size;
      dat2.byte = 0;
      dat2.bit = 0;
      dat2.opts = 0;
      dat2.version = R_INVALID;
      dat2.from_version = R_INVALID;
      dat2.fh = NULL;

      (void)dwg_decode (&dat2, &dwg2);
      dwg_free (&dwg2);
    }

  return 0;
}