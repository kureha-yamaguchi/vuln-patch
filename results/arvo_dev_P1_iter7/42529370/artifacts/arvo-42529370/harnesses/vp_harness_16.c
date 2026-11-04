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

/* Route: keep the reference harness's byte-to-API mapping (feed (data,size)
 * straight to dwg_decode via a Bit_Chain), but steer the version dispatch so
 * we only ever enter:
 *   - the pre-R13 path (decode_preR13 -> decode_preR13_entities), which the
 *     recorded PoC (AC1006) exercises -> keeps the anchor; and
 *   - the R2007 path (decode_R2007 -> read_2007_section_objects ->
 *     dwg_decode_add_object -> obj_string_stream) for AC1021 inputs -> the
 *     NEW route this harness is assigned (H8).
 *
 * We explicitly REJECT the R13..R2000 magic band (AC1012..AC1018) so we never
 * fall through to decode_R13_R2000 -> dwg_decode_header_variables, whose
 * bit_read_B / bit_read_BB over-reads are unrelated bugs this set must avoid.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 6)
    return 0;

  /* Only accept the two families we want to drive. Must start with "AC". */
  if (data[0] != 'A' || data[1] != 'C')
    return 0;

  char magic[7];
  memcpy (magic, data, 6);
  magic[6] = '\0';

  /* Allowed pre-R13 magics (the PoC uses AC1006). These dispatch through
   * dwg_decode -> decode_preR13 -> decode_preR13_entities (the anchor). */
  int is_prer13 = (strcmp (magic, "AC1006") == 0) /* R10 */
                  || (strcmp (magic, "AC1004") == 0) /* R9 */
                  || (strcmp (magic, "AC1009") == 0) /* R11/R12 */
                  || (strncmp (magic, "AC1.", 4) == 0) /* R1.x */
                  || (strncmp (magic, "AC2.", 4) == 0) /* R2.x */
                  || (strncmp (magic, "AC10", 4) == 0 && magic[4] == '0'); /* AC100x */

  /* The NEW route: R2007 == AC1021 -> decode_R2007 -> obj_string_stream. */
  int is_r2007 = (strcmp (magic, "AC1021") == 0);

  /* Reject R13..R2000 band (AC1012..AC1018) and everything else, so we never
   * drive the unrelated decode_R13_R2000 header-variable parser. */
  if (!is_prer13 && !is_r2007)
    return 0;

  /* To keep the PoC (AC1006) a valid crashing seed we forward it exactly as
   * the reference harness does: Bit_Chain over (data,size), no re-encode. */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* Exploration around the anchor: once the file decoded (either the
       * pre-R13 or the R2007 path produced objects), drive the resulting
       * state through region functions no accepted harness in this set has
       * exercised yet, so the fixed build actually explores past the anchor.
       *
       * dwg_resolve_objectrefs_silent walks the object refs the decoder
       * produced; for an over-sized / partially decoded pre-R13 or R2007
       * file those refs may carry section-bounds-trusted sizes. */
      dwg_resolve_objectrefs_silent (&dwg);

      /* Touch the model-space / block-control structures the decoders set up,
       * exercising the resolve/ref lookup helpers on the decoded objects. */
      Dwg_Object *mspace = dwg_model_space_object (&dwg);
      (void)mspace;
      (void)dwg_block_control (&dwg);
    }

  dwg_free (&dwg);
  return 0;
}