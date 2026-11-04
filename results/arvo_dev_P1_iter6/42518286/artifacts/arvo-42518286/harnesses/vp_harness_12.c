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

/* H7 variant route: round-trip the decoded pre-R13 document through
 * dwg_encode + a second dwg_decode, then exercise dwg_free_object (a
 * public EXPORT not called by any accepted harness) on the re-decoded
 * copy's individual objects before the full dwg_free.  This walks the
 * object_ref / header-var alias teardown along a different object graph
 * (one produced by the encoder, not by the file loader), so the same
 * root-cause alias between header_vars refs and object_ref[] entries is
 * re-exercised through a call sequence the set has not taken.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference harness's bytes-to-API mapping: the PoC is a raw
     DWG buffer handed straight to dwg_decode. Only take the DWG branch
     (leading 'AC'), which is where the pre-R13 header-var free lives. */
  if (size < 3)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* Snapshot for the metamorphic oracle. */
  BITCODE_BL orig_objs = dwg.num_objects;
  Dwg_Version_Type orig_ver = dwg.header.version;

  /* NEW ROUTE: re-encode the decoded document.  This re-serialises the
     same header-var handle refs and object_ref[] entries, which the
     encoder reads as shared pointers. */
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, &dat);
  /* keep the decoded version so the encoder stays pre-R13 for the PoC */
  out_dat.version = dwg.header.version;
  out_dat.from_version = dwg.header.from_version;

  int enc = dwg_encode (&dwg, &out_dat);

  if (enc < DWG_ERR_CRITICAL && out_dat.chain && out_dat.size > 2
      && out_dat.chain[0] == 'A' && out_dat.chain[1] == 'C')
    {
      /* Decode the encoder output into a FRESH document: a different
         object graph exercising the same alias/free teardown. */
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      dat2.chain = out_dat.chain;
      dat2.size = out_dat.size;
      dat2.byte = 0;
      dat2.bit = 0;
      dat2.version = out_dat.version;
      dat2.from_version = out_dat.from_version;
      memset (&dwg2, 0, sizeof (dwg2));

      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          /* Metamorphic oracle: a lossless decode/encode/decode of a
             pre-R13 document should not invent or lose objects wildly.
             We only flag a gross structural disagreement that no correct
             implementation would produce (object count explosion) and
             only when both decodes succeeded for the same pre-R13
             dialect.  This catches a fix that silently corrupts the
             object_ref teardown instead of just suppressing the free. */
          if (orig_ver < R_13 && dwg2.header.version < R_13
              && orig_objs != 0 && dwg2.num_objects > orig_objs
              && (dwg2.num_objects - orig_objs) > orig_objs)
            {
              fprintf (stderr,
                       "[oracle:preR13-rt-objcount] decode/encode/decode "
                       "grew num_objects %u -> %u\n",
                       (unsigned)orig_objs, (unsigned)dwg2.num_objects);
              abort ();
            }

          /* NEW CALL: drive the re-decoded non-control objects through
             the public dwg_free_object EXPORT individually.  This frees
             their refs (which also live in dwg2.object_ref[]) before the
             object_ref loop in dwg_free runs, directly stressing the
             same unguarded alias the root cause describes, via a
             function no accepted harness calls. */
          for (BITCODE_BL i = 0; i < dwg2.num_objects; ++i)
            {
              if (!dwg_obj_is_control (&dwg2.object[i]))
                dwg_free_object (&dwg2.object[i]);
            }

          /* Full teardown of the re-decoded copy: object_ref loop and
             header-var free now run over objects we partially freed and
             over the control objects we left alone. */
          dwg_free (&dwg2);
        }
      else
        {
          dwg_free (&dwg2);
        }
    }

  if (out_dat.chain)
    bit_chain_free (&out_dat);

  /* Teardown of the original decoded document (the anchored site). */
  dwg_free (&dwg);

  return 0;
}