/*****************************************************************************/
/* Sibling-bug harness for the preR13 entity decoder heap-buffer-overflow.    */
/*                                                                           */
/* Root cause (observed): decode_preR13_entities() at src/decode.c:6898      */
/* does a memcpy sized from values read out of the DWG header (entities_end  */
/* - entities_start, or block/extras size fields, or an UNKNOWN_UNTIL copy)  */
/* without validating those offsets against dat->size.  The recorded PoC is  */
/* a 496-byte "AC1006" (pre-R13) file whose header sizes drive a 8406-byte   */
/* read past the end of the mmapped input buffer.                            */
/*                                                                           */
/* The reference harness drives bytes straight into dwg_decode() for any     */
/* input beginning with "AC".  We keep that exact mapping (dat.chain = data, */
/* dat.size = size, no re-encode, no length prefix) so the PoC remains a     */
/* valid seed, then diverge: we drive the decoded state deeper through the   */
/* public accessor functions that decode_preR13_entities itself calls        */
/* (dwg_model_space_object, dwg_next_handle, dwg_model_space_ref,            */
/* dwg_block_control, dwg_resolve_objectrefs_silent), exercising the same    */
/* under-fuzzed call graph along paths the generic target never takes.       */
/*                                                                           */
/* Siblings we hope to surface: the same size-from-header assumption in the  */
/* BLOCKS / EXTRAS entity sections (decode_preR13_section), and in the       */
/* object/handle resolution that runs over the partially-populated object    */
/* vector built by the overflowing decode.                                   */
/*****************************************************************************/

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode() itself bails for size < 58; keep a cheap early-out so we
     don't spend cycles on inputs that can't reach the preR13 path. */
  if (size < 58)
    return 0;

  /* Anchor: same bytes-to-API mapping as the reference harness.  The PoC
     begins with "AC1006", so only the DWG branch is relevant here; mimic the
     reference target's 'AC' gate so mutated non-AC inputs are ignored exactly
     as upstream ignores them (they'd hit the DXF/JSON branches we don't want). */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* The library treats dat->chain as read-only during decode, but the exact
     overflow is a READ past dat->size, so the buffer bounds must match the
     fuzzer-owned region precisely.  Do NOT copy/pad: padding would mask the
     out-of-bounds read.  Point straight at the fuzzer buffer like the ref. */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));
  dwg.opts = 0;

  /* Primary path: dwg_decode -> decode_preR13 -> decode_preR13_entities.
     This is the exact crash path from the report. */
  int error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* EXPLORE: the decode completed (or recovered) non-critically.  Now run
         the decoded state through the same accessors decode_preR13_entities
         uses internally, plus the handle/ref resolution the preR13 path kicks
         off.  These walk the object vector that the overflowing loop builds,
         so a sibling off-by-one in sizing leaves these resolvers reading
         beyond num_objects / dangling refs. */

      Dwg_Object *ms = dwg_model_space_object (&dwg);
      if (ms && ms->fixedtype == DWG_TYPE_BLOCK_HEADER
          && ms->tio.object && ms->tio.object->tio.BLOCK_HEADER)
        {
          Dwg_Object_BLOCK_HEADER *hdr = ms->tio.object->tio.BLOCK_HEADER;
          /* Touch the field decode_preR13_entities writes/reads. */
          volatile BITCODE_RL off = hdr->block_offset_r11;
          (void)off;
          if (!ms->handle.value)
            ms->handle.value = dwg_next_handle (&dwg);
        }

      Dwg_Object_Ref *msref = dwg_model_space_ref (&dwg);
      if (msref)
        {
          Dwg_Object *obj = dwg_ref_object (&dwg, msref);
          (void)obj;
        }

      Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
      (void)bc;

      /* Walk every decoded object: a mis-sized entity loop produces an
         object count that outruns the allocation, which these iterators
         will read through. */
      for (BITCODE_BL i = 0; i < dwg.num_objects; i++)
        {
          Dwg_Object *o = &dwg.object[i];
          if (!o)
            break;
          volatile unsigned st = (unsigned)o->supertype;
          volatile BITCODE_RLL h = o->handle.value;
          (void)st;
          (void)h;
        }

      /* Resolve the ref graph the preR13 decode left dirty; this chases the
         handles produced by dwg_next_handle / dwg_add_handleref above. */
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  return 0;
}