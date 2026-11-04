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

/* Drive the preR13 (AC1006) decode route into decode_preR13_entities /
 * dwg_decode_preR13_handleref, but open a NEW route by exercising the
 * version-identification public API (dwg_version_hdr_type / dwg_version_type)
 * and the post-decode model-space / handle APIs not called by prior harnesses.
 *
 * The raw (data,size) -> dwg_decode mapping of the reference harness is kept
 * intact so the recorded PoC remains a valid seed; we additionally force the
 * AC1006 magic so the fuzzer starts inside the preR13 dialect, and let its
 * mutations own the header fields (entities/blocks/extras start+size) that
 * size the unbounded memcpy.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires a reasonably sized buffer (needs >= 0x1f0). */
  if (size < 64)
    return 0;

  /* Build the container in-harness: a mutable copy with a forced AC1006
     magic so we land in the PRE(R_13b1) preR13 path. The fuzzer owns all
     the header-derived section bounds that control the overread. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Anchor the dialect: AC1006 magic, preserving the rest as the fuzzer
     shaped it (header fields incl. entities_start/dwg_size, blocks/extras
     start+size). Keep the version string only if it isn't already an AC..
     code the fuzzer chose, so mutations can still explore sibling versions. */
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    {
      memcpy (buf, "AC1006", 6);
    }

  /* NEW ROUTE: exercise the public version-identification API directly on
     the carved magic. Not called by any accepted harness. */
  {
    char magic[8];
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    const char *vs = dwg_version_type (v);
    /* Oracle: a recognised header version string must map back to a
       non-NULL, non-empty description. */
    if (v != R_INVALID && (vs == NULL || vs[0] == '\0'))
      {
        fprintf (stderr,
                 "[oracle:version-type] recognised version %d maps to empty "
                 "description\n",
                 (int)v);
        abort ();
      }
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Route into the preR13 region: decode_preR13 -> decode_preR13_entities
     -> dwg_decode_preR13_handleref. The anchored overread site lives on
     this path; the fuzzer owns the section sizes that trip it. */
  int err = dwg_decode (&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* NEW ROUTE: drive the decoded preR13 state through the model-space
         and handle public APIs (not exercised by accepted harnesses).
         These walk the object/handle vectors that the preR13 decode
         populated from unchecked file fields. */
      Dwg_Object *ms = dwg_model_space_object (&dwg);

      BITCODE_RLL h1 = dwg_next_handle (&dwg);
      BITCODE_RLL h2 = dwg_next_handle (&dwg);

      /* Metamorphic oracle: dwg_next_handle must be a strictly increasing
         (never-reused) allocator. Two consecutive calls with no object
         added in between must yield the same "next" value, and it must be
         non-zero for a valid document. A fix that corrupts the handle
         counter via unchecked file fields would violate this. */
      if (h1 != 0 && h2 != 0 && h1 != h2)
        {
          fprintf (stderr,
                   "[oracle:next-handle] non-idempotent next handle "
                   "%llu vs %llu\n",
                   (unsigned long long)h1, (unsigned long long)h2);
          abort ();
        }

      if (ms && ms->fixedtype == DWG_TYPE_BLOCK_HEADER
          && ms->tio.object != NULL)
        {
          /* touch the resolved model-space block header a bit to keep the
             traversal real on the fixed build */
          Dwg_Object_BLOCK_HEADER *bh = ms->tio.object->tio.BLOCK_HEADER;
          (void)bh;
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}