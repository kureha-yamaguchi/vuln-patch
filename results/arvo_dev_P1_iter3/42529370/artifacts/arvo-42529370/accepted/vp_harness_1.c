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
 * H2: decode_preR13_entities (EXTRAS_SECTION_INDEX path).
 *
 * Root cause: decode_preR13 derives extras_start / extras_size directly from
 * file-supplied header fields (header.spec) and passes the unclamped
 * (extras_end - extras_start) length into decode_preR13_entities, which copies
 * entity bytes without bounding against dat->size. A crafted extras_size that
 * exceeds the real buffer overflows the chain in the same memcpy as the
 * recorded entities-path crash, through a different section index.
 *
 * Route: LLVMFuzzerTestOneInput -> dwg_decode -> decode_preR13 ->
 *        decode_preR13_section(SECTION_EXTRAS) -> decode_preR13_entities
 *        with entity_section == EXTRAS_SECTION_INDEX.
 *
 * Anchor: keep the reference harness's bytes-to-API mapping (feed the raw
 * (data, size) buffer straight into dwg_decode via a Bit_Chain, no re-encode,
 * no length prefix). The recorded PoC remains a valid seed.
 *
 * Explore: the extras path is only reached for versions that do NOT early-
 * return at R_2_0b (decode_preR13 returns before SECTION_BLOCK/SECTION_EXTRAS
 * for PRE(R_2_0b)). So to push the fuzzer toward the extras site we nudge the
 * magic/version prefix of the carved buffer toward a later preR13 code while
 * leaving all the size/offset bytes (extras_size lives in the header area that
 * the mutator can freely perturb) under the fuzzer's full control.
 */

static const char *const later_magics[] = {
  "AC1001", /* R_2_0b     */
  "AC1002", /* R_2_10     */
  "AC1003", /* R_2_21     */
  "AC1004", /* R_2_22     */
  "AC1006", /* R_9  (PoC) */
  "AC1009", /* R_11/R_12  */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode rejects anything < 58 bytes; need a header area too. */
  if (size < 64)
    return 0;

  /* Make a mutable copy so we can set the version prefix without re-encoding
     the body: every byte after offset 6 stays exactly as the fuzzer produced
     it, including all the header size/offset fields that feed extras_size. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* The reference harness only enters dwg_decode when chain[0]=='A' &&
     chain[1]=='C'. Preserve that; and steer the version toward one of the
     later preR13 codes so the extras/blocks sections are actually reached
     (PRE(R_2_0b) returns before SECTION_EXTRAS). Which one is selected is
     driven by a fuzzer-controlled byte, so mutations explore all of them --
     the original PoC's own AC1006 stays in the rotation. */
  {
    unsigned idx = (unsigned)buf[6] % (sizeof (later_magics)
                                       / sizeof (later_magics[0]));
    memcpy (buf, later_magics[idx], 6);
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real decoder exactly like the reference harness does for the
     DWG branch -- same Bit_Chain construction, same single public call. All
     the section sizing (entities/blocks/extras) is computed inside from the
     file-controlled header fields in buf. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}