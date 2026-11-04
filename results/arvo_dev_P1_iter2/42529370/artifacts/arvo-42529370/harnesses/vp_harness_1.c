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
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

/*
 * Harness: direct route into decode_preR13_entities via dwg_decode.
 *
 * Root cause: decode_preR13_entities (and the whole pre-R13 decode path)
 * trusts section start/end/size fields parsed from the header
 * (dwg->header.entities_start/entities_end, blocks_* and extras_*) without
 * bounding them against dat->size. The crash is a memcpy READ of 8406 bytes
 * past the end of the buffer, sized from one of those attacker-controlled
 * section lengths. Any pre-R13 DWG ("AC1006", "AC1009", "AC1.50", ...) whose
 * header lengths exceed the actual file can reach the same out-of-bounds
 * memcpy via a different section (entities / blocks / extras) or a different
 * object type inside decode_preR13_entities.
 *
 * Anchor: the PoC starts with "AC1006..." and must flow unmodified into
 * dwg_decode, exactly as the reference harness routes an input whose first
 * two bytes are 'A','C'. We take the most direct path: feed (data,size)
 * straight to dwg_decode and let the fuzzer mutate the pre-R13 header fields.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode itself requires at least 58 bytes; bail early otherwise. */
  if (size < 2)
    return 0;

  /* Only drive the DWG decode path (the touched region). The pre-R13
     branch is selected inside dwg_decode by the magic version code, which
     comes from the input's leading bytes — keep them verbatim so the
     recorded "AC1006" PoC stays a valid seed. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Same bytes-to-API mapping as the reference harness: chain points
     directly at the fuzz buffer, size is the fuzz size. No copy, no
     re-encode, no length prefix. */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive straight into dwg_decode -> decode_preR13 -> decode_preR13_entities.
     Whatever the return value, always free to keep the arena clean. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  return 0;
}