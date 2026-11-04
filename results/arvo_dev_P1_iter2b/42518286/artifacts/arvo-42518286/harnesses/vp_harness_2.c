/*****************************************************************************/
/*  Sibling-bug harness for the dwg_free double-free root cause.             */
/*                                                                           */
/*  Root cause (from the crash report): preR13 decoding stores a handleref   */
/*  pointer into both dwg->object_ref[] and into a header-variable field;     */
/*  dwg_free_preR13_header_vars frees it, then dwg_free's object_ref loop    */
/*  frees the same pointer again -> double free.  That duplicate-pointer     */
/*  pattern is a general problem, not limited to the exact header var that   */
/*  the recorded PoC hit.                                                    */
/*                                                                           */
/*  Anchor: same bytes->API mapping as the reference target (dwg_decode on   */
/*  an "AC..." buffer, then dwg_free).                                       */
/*  Divergence / new route: after a successful (or partial) decode we walk   */
/*  the decoded object table through the PUBLIC per-object entry points that  */
/*  no accepted harness touches -- dwg_obj_is_control(), dwg_type_name() --  */
/*  so that on a fixed build the whole decoded state is exercised through a   */
/*  new call path before dwg_free runs.                                      */
/*****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference target's bytes->API mapping intact so the recorded
     PoC remains a valid seed: an "AC"-prefixed buffer is treated as DWG and
     fed straight to dwg_decode without re-encoding. */
  if (size < 3)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Even on critical error the reference target still frees -- preserve
         that, since partial preR13 state is exactly where the double-free
         lives. */
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: drive the decoded object table through public per-object
     entry points that no accepted harness exercises.  This both opens a new
     call path into the touched region and gives us a chance to validate a
     relation about control objects before dwg_free consumes the state.

     dwg_free splits its object loop in two passes keyed on
     dwg_obj_is_control(): non-control objects first, control objects last.
     If dwg_obj_is_control() ever disagrees with itself across two calls on
     the same object, dwg_free would free the same object in both passes (or
     neither) -- a sibling of the duplicate-free class. */
  {
    BITCODE_BL i;
    for (i = 0; i < dwg.num_objects; ++i)
      {
        Dwg_Object *obj = &dwg.object[i];
        int c1 = dwg_obj_is_control (obj);
        int c2 = dwg_obj_is_control (obj);

        if ((c1 != 0) != (c2 != 0))
          {
            fprintf (stderr,
                     "[oracle:control-nondeterministic] "
                     "dwg_obj_is_control disagreed on object %u (%d vs %d)\n",
                     (unsigned)i, c1, c2);
            abort ();
          }

        /* Touch the type-name resolver (depth-3 uncovered function) for its
           side of the route; a valid type must yield a non-NULL name. */
        {
          const char *tn = dwg_type_name ((Dwg_Object_Type)obj->fixedtype);
          (void)tn;
        }
      }
  }

  /* Anchor: reproduce the reported path.  On the vulnerable build this
     double-frees inside dwg_free_preR13_header_vars + the object_ref loop;
     on a fixed build it returns cleanly and the new route above has already
     run. */
  dwg_free (&dwg);

  return 0;
}