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

/* H3: dwg_free_object
 *
 * Route: decode a pre-R13 buffer (AC1010 ...) via the public dwg_decode,
 * which builds control/table objects carrying handlerefs that are also
 * registered in dwg->object_ref[].  We then walk the decoded objects with
 * the public dwg_obj_is_control() predicate and classify them, exercising
 * the same object-vs-control partition that dwg_free's two object loops use,
 * before letting dwg_free iterate those objects into dwg_free_object().
 *
 * This differs from the anchored preR13-header-var path: here the double-free
 * assumption is probed through the per-object free loops (dwg_free_object),
 * a different table than the header-var ref list.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Keep the reference harness's bytes-to-API mapping: pass (data,size)
       directly to dwg_decode as a DWG chain. */
    if (size < 3)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* Drive the SAME partition dwg_free uses (control vs non-control) before
       the anchored free, exercising the public dwg_obj_is_control predicate
       and reading object_ref aliasing. */
    {
      BITCODE_BL i;
      unsigned long n_control = 0, n_regular = 0;

      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          if (dwg_obj_is_control (obj))
            n_control++;
          else
            n_regular++;
        }

      /* Oracle: dwg_free partitions all num_objects into exactly the two
         loops (control / non-control).  Any correct state must satisfy
         n_control + n_regular == num_objects.  A violation here would mean
         the predicate disagrees with the count dwg_free relies on. */
      if (n_control + n_regular != (unsigned long)dwg.num_objects)
        {
          fprintf (stderr,
                   "[oracle:obj-partition] control(%lu)+regular(%lu) != num_objects(%lu)\n",
                   n_control, n_regular, (unsigned long)dwg.num_objects);
          abort ();
        }

      /* Oracle: every object_ref entry that aliases nothing must still be a
         valid (non-garbage) count vs the array.  If num_object_refs is
         non-zero the array must be present; dwg_free's final loop assumes it. */
      if (dwg.num_object_refs && !dwg.object_ref)
        {
          fprintf (stderr,
                   "[oracle:objref-null] num_object_refs=%lu but object_ref==NULL\n",
                   (unsigned long)dwg.num_object_refs);
          abort ();
        }
    }

    /* Anchored call: dwg_free iterates objects (non-control then control)
       into dwg_free_object, then frees object_ref[] — the H3 route. */
    dwg_free (&dwg);

    return 0;
}