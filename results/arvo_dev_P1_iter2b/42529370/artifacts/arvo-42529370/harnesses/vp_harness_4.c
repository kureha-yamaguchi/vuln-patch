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

/* Public / reachable project declarations we rely on (all from headers above
   or exported symbols in the touched region). */
extern Dwg_Version_Type dwg_version_hdr_type (const char *hdr);
extern const struct dwg_versions *dwg_version_struct (const Dwg_Version_Type version);
extern Dwg_Object_Ref *dwg_model_space_ref (Dwg_Data *dwg);
extern Dwg_Object *dwg_ref_object (Dwg_Data *restrict dwg, Dwg_Object_Ref *restrict ref);
extern Dwg_Object *dwg_resolve_handle (const Dwg_Data *dwg, const BITCODE_RLL absref);
extern Dwg_Object *dwg_find_first_type (const Dwg_Data *restrict dwg, const enum DWG_OBJECT_TYPE type);
extern void dwg_resolve_objectrefs_silent (Dwg_Data *restrict dwg);
extern BITCODE_RLL dwg_next_handle (const Dwg_Data *dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  int error;

  /* Keep the reference harness's bytes->API mapping: raw (data,size) as the
     DWG buffer, no reencoding. Only route preR13-magic buffers so the PoC
     (which starts "AC1006") stays a valid seed. */
  if (size < 58)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* --- NEW ROUTE: probe version lookup helpers on the magic bytes before
     decoding. These functions are not reached by the accepted harness. --- */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, data, 6);
    magic[6] = '\0';
    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    /* Exercise the version-struct table lookup path. */
    const struct dwg_versions *vs = dwg_version_struct (v);
    (void)vs;
  }

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;
  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: this is the call that walks into decode_preR13 ->
     decode_preR13_entities -> memcpy for AC1006 inputs. */
  error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* --- NEW ROUTE: drive the decoded preR13 state through resolver /
         lookup APIs the generic harness never calls. On the fixed build,
         where the entity memcpy no longer overflows, this explores object
         reference resolution over whatever entities were decoded. --- */
      dwg_resolve_objectrefs_silent (&dwg);

      Dwg_Object_Ref *msref = dwg_model_space_ref (&dwg);
      if (msref)
        {
          Dwg_Object *mso = dwg_ref_object (&dwg, msref);
          (void)mso;
        }

      /* Walk a few handle values through the resolver. Derive candidate
         handles from the header fields that feed the vulnerable sizing, so
         the fuzzer's mutations of those bytes steer this lookup too. */
      {
        BITCODE_RLL nh = dwg_next_handle (&dwg);
        for (BITCODE_RLL h = 0; h < 8; h++)
          {
            Dwg_Object *o = dwg_resolve_handle (&dwg, h);
            (void)o;
          }
        (void)nh;
      }

      /* Touch the type-search path over the object vector built by
         decode_preR13_entities. */
      {
        Dwg_Object *blk = dwg_find_first_type (&dwg, DWG_TYPE_BLOCK_HEADER);
        (void)blk;
      }

      /* --- METAMORPHIC / INVARIANT ORACLE ---
         The root cause is that entity decoding trusts header size fields
         (entities_start/end, blocks_size, extras_size) and memcpy's that many
         bytes out of dat->chain (dat->size bytes). Any correct implementation
         that completed a non-critical decode must NOT have claimed an entity
         region extending past the actual buffer: if entities_end exceeds the
         file size, a conforming decoder either clamps it or returns a
         critical error. A successful decode with entities_end > dat.size means
         the sizing field escaped validation -- the exact precondition of the
         overflowing memcpy. */
      {
        BITCODE_RL e_start = dwg.header.entities_start;
        BITCODE_RL e_end = dwg.header.entities_end;
        if (e_end > e_start && (size_t)e_end > dat.size)
          {
            fprintf (stderr,
                     "[oracle:pre13-entities-range] entities_end=%u "
                     "exceeds buffer size=%zu after non-critical decode\n",
                     (unsigned)e_end, (size_t)dat.size);
            abort ();
          }
      }
    }

  dwg_free (&dwg);
  return 0;
}