#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow in decode_preR13_entities
 * (src/decode.c:6898, memcpy), reached via:
 *     dwg_decode -> decode_preR13 -> decode_preR13_entities -> memcpy
 *
 * Root cause: decode_preR13_entities trusts length/size/offset fields parsed
 * out of the preR13 header (entities_start, entities_end, blocks/extras
 * start/size, per-entity sizes) without validating them against dat->size.
 * A bit_read_TF / memcpy then copies 'size' bytes from a position past the
 * end of the mapped chain, over-reading the heap buffer.
 *
 * The reference harness feeds (data,size) straight into dwg_decode when the
 * magic starts with "AC". We keep that exact bytes->API mapping (no prefix,
 * no re-encode) so the recorded PoC stays a valid seed, then EXPLORE around
 * the anchor by:
 *   - running the decode again on the same bytes (re-entrant / idempotent use)
 *   - driving the resulting dwg through additional public accessors that walk
 *     the same preR13 structures the vulnerable path builds.
 */

/* Public accessors declared in dwg.h that walk the decoded structures. */
extern Dwg_Object *dwg_model_space_object (Dwg_Data *dwg);
extern Dwg_Object_Ref *dwg_model_space_ref (Dwg_Data *dwg);
extern Dwg_Object_BLOCK_CONTROL *dwg_block_control (Dwg_Data *dwg);
extern BITCODE_RLL dwg_next_handle (const Dwg_Data *dwg);

static void
exercise (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Same bytes->API mapping as the reference harness. */
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Mirror the reference harness's gate: only drive dwg_decode for DWG. */
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      int err = dwg_decode (&dat, &dwg);
      if (err < DWG_ERR_CRITICAL)
        {
          /* EXPLORE: touch the freshly-decoded preR13 structures through
             public accessors the reference harness does not call here. */
          Dwg_Object *ms = dwg_model_space_object (&dwg);
          (void)ms;
          Dwg_Object_Ref *msr = dwg_model_space_ref (&dwg);
          (void)msr;
          Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
          (void)bc;
          (void)dwg_next_handle (&dwg);

          if (ms && ms->tio.object && ms->tio.object->tio.BLOCK_HEADER)
            {
              Dwg_Object_BLOCK_HEADER *hdr = ms->tio.object->tio.BLOCK_HEADER;
              (void)hdr->block_offset_r11;
            }
        }
    }

  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects anything smaller anyway */
    return 0;

  /* Anchor: decode the PoC bytes exactly as the reference harness does. */
  exercise (data, size);

  /* EXPLORE: re-entrant / idempotent use. Decoding the same bytes twice must
     not behave differently or over-read differently — any divergence in the
     over-read path is the same root-cause family. Fresh Dwg_Data each time so
     this is a clean second decode, not a stale-state read. */
  exercise (data, size);

  return 0;
}