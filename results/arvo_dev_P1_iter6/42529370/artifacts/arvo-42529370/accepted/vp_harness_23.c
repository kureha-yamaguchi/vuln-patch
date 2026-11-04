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

/* Public / region entry points we call. Declared via the project headers
   above (dwg.h / decode.h). We rely on these being visible; dwg_find_first_type
   and dwg_version_type are part of the reachable region and declared in the
   project's public/internal headers included here. */
extern Dwg_Object *dwg_find_first_type (const Dwg_Data *restrict dwg,
                                        const enum DWG_OBJECT_TYPE type);
extern const char *dwg_version_type (const Dwg_Version_Type version);
extern Dwg_Version_Type dwg_version_hdr_type (const char *hdr);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 2)
    return 0;

  /* ANCHOR: map bytes to the API exactly as the reference harness does.
     Raw (data,size) into the Bit_Chain, no prefix consumed, no re-encode.
     The PoC begins with "AC1006..." so the 'A','C' branch is taken and
     dwg_decode runs the preR13 path -> decode_preR13 -> decode_preR13_entities
     -> decode_entity_preR13 (H4). The per-entity size/handle fields come
     straight from the fuzzed bytes. */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
    return 0;

  /* NEW ROUTE (pre-decode): probe the version-string mapping that selects the
     decode dialect. dwg_version_type is not yet exercised by the set. We feed
     it the from_version that the magic bytes resolve to, driving the same
     fuzzed prefix through a different region function before the anchored
     decode. */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, dat.chain, 6);
    magic[6] = '\0';
    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    const char *vs = dwg_version_type (v); /* not-yet-exercised */
    if (vs)
      {
        /* touch the result so it is not optimized away */
        volatile size_t n = strlen (vs);
        (void)n;
      }
  }

  /* ANCHORED CALL: this is where the PoC crashes on the vulnerable build,
     inside decode_preR13_entities' per-entity memcpy, having traversed
     decode_entity_preR13 for each object (H4). */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE (post-decode, only runs on the FIXED build where the anchored
     call no longer crashes): drive the decoded preR13 object vector through
     dwg_find_first_type (not yet exercised). This walks dwg->object[],
     exercising the entity records that decode_entity_preR13 populated with
     fuzzer-controlled sizes/handles, reaching deeper into the region along a
     route no accepted harness takes. */
  {
    /* A few representative types that preR13 entity decoding can produce. */
    const enum DWG_OBJECT_TYPE types[] = {
      DWG_TYPE_LINE,   DWG_TYPE_CIRCLE, DWG_TYPE_ARC,
      DWG_TYPE_TEXT,   DWG_TYPE_POINT,  DWG_TYPE_INSERT,
      DWG_TYPE_BLOCK,  DWG_TYPE_ENDBLK, DWG_TYPE_POLYLINE_2D,
      DWG_TYPE_VERTEX_2D
    };
    size_t i;
    for (i = 0; i < sizeof (types) / sizeof (types[0]); i++)
      {
        Dwg_Object *o = dwg_find_first_type (&dwg, types[i]);
        if (o)
          {
            /* touch fields that the entity decode filled from the file:
               reading o->type / o->address / o->common_size forces the
               library to have produced a consistent object header. */
            volatile unsigned t = (unsigned)o->type;
            volatile size_t a = (size_t)o->address;
            (void)t;
            (void)a;

            /* Oracle: a decoded object's recorded address must lie within the
               input buffer that produced it. Any correct preR13 decode places
               obj->address at a byte offset it actually read from. An address
               past dat.size means the decoder trusted a file-declared size that
               ran off the end — the exact root cause behind the memcpy
               overflow, surfaced here without a crash. */
            if (o->parent == &dwg && o->address > (unsigned long)size
                && o->supertype == DWG_SUPERTYPE_ENTITY)
              {
                fprintf (stderr,
                         "[oracle:addr_past_buffer] entity type=%u "
                         "address=0x%zx exceeds input size=%zu\n",
                         (unsigned)o->type, (size_t)o->address, size);
                abort ();
              }
          }
      }
  }

  dwg_free (&dwg);
  return 0;
}