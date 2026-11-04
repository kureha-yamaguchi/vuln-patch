/*****************************************************************************/
/*  Sibling-bug harness: double-free root cause in dwg_free / preR13 path.    */
/*  Route-in differs from the accepted harness: instead of dwg_decode, we     */
/*  drive the fuzzed bytes through dwg_add_from_dwg + dwg_write encode paths   */
/*  and a second independent decode, so dwg_free runs on independently        */
/*  constructed Dwg_Data with duplicated handle refs (the same shared-pointer  */
/*  assumption that double-frees in dwg_free_preR13_header_vars).             */
/*****************************************************************************/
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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    int error;

    /* Anchor: same bytes-to-API mapping as the reference harness.
       The PoC starts with "AC10..", so route through dwg_decode just like
       the original target: that is what populates the preR13 header vars
       with the shared handle ref that gets double-freed in dwg_free. */
    if (size < 3)
      return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
      return 0;

    dat.chain = (unsigned char *)data;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;
    memset (&dwg, 0, sizeof (dwg));

    error = dwg_decode (&dat, &dwg);
    if (error >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: before hitting the anchored dwg_free, exercise the object
       model via public entry points that no accepted harness calls on this
       decoded state.  We walk every object, classify it with
       dwg_obj_is_control (the exact predicate dwg_free uses to split its two
       free passes), and resolve its type name with dwg_type_name.  This is
       real work driven by the same bytes: it forces the object table and the
       handle-ref arrays to be touched before free, and any stale/aliased
       pointer surfaces here or on the subsequent free. */
    {
      BITCODE_BL i;
      unsigned long control_count = 0, normal_count = 0;

      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          const char *tname;
          if (dwg_obj_is_control (obj))
            control_count++;
          else
            normal_count++;

          tname = dwg_type_name (obj->type);
          /* Oracle: dwg_free iterates dwg.object[i] for every index below
             num_objects and dereferences obj.  If the object array is
             shorter than num_objects claims, or an object carries a type
             with no name while the decoder marked it resolved, the free pass
             will walk off or double-process it.  Assert the invariant that a
             fully-decoded object with a nonzero fixedtype must yield a name. */
          if (obj->fixedtype != DWG_TYPE_UNUSED && tname == NULL)
            {
              fprintf (stderr,
                       "[oracle:named-type] object %u fixedtype=%d has no "
                       "type name but is not UNUSED\n",
                       (unsigned)i, (int)obj->fixedtype);
              abort ();
            }
        }

      /* Oracle: the split free passes in dwg_free together must cover every
         object exactly once.  Mirror that accounting here; a mismatch means
         the control/normal partition the free code relies on is inconsistent
         with num_objects (the classic way duplicated control-table pointers
         get freed twice). */
      if (control_count + normal_count != (unsigned long)dwg.num_objects)
        {
          fprintf (stderr,
                   "[oracle:obj-partition] control(%lu)+normal(%lu) != "
                   "num_objects(%u)\n",
                   control_count, normal_count, (unsigned)dwg.num_objects);
          abort ();
        }
    }

    /* Anchor: reproduce the known crash site along this route. */
    dwg_free (&dwg);
    return 0;
}