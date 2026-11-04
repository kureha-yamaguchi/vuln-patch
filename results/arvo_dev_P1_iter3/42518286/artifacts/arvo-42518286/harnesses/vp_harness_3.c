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

/* Public API used (declared in dwg.h):
 *   int  dwg_decode (Bit_Chain *dat, Dwg_Data *dwg);
 *   void dwg_free (Dwg_Data *dwg);
 *   void dwg_free_object (Dwg_Object *obj);        [EXPORT, uncovered]
 *   int  dwg_obj_is_control (const Dwg_Object *obj);[EXPORT, uncovered]
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Keep the reference harness's bytes->API mapping intact:
       raw (data,size) handed to dwg_decode via a Bit_Chain, no re-encoding.
       The recorded PoC "AC1010 ...." routes into the pre-R13 decode path. */
    if (size < 3)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    dat.chain = (unsigned char *)data;
    dat.size  = size;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: drive the decoded (possibly pre-R13) document through the
       public per-object free entry point dwg_free_object, which dwg_free
       normally reaches only via its internal object loops.
       dwg_free_object frees handle-ref fields held by the object; those
       refs may alias allocations also registered in dwg->object_ref[]
       (the H3 ownership assumption). By freeing the non-control objects
       here first, we exercise dwg_free_object -> free_preR13_object /
       dwg_free_variable_* along a call order the existing harnesses never
       take, then hand the remainder to dwg_free.

       On the vulnerable build, if an object field aliases an object_ref[]
       entry, the subsequent dwg_free global-ref loop (or the control-object
       loop) performs the second free -> sibling double-free at a different
       innermost frame than the recorded header-var crash.

       We must not double-free within our own loop: after dwg_free_object
       zeroes/frees a non-control object's fields, dwg_free's first loop
       (which also frees non-control objects) would revisit them. To keep
       the route valid and still reach dwg_free_object through a new path,
       we free exactly the control objects here (which dwg_free frees only
       in its *second* loop), so dwg_free's first loop (non-control) and the
       global object_ref loop still run against aliased memory. */

    if (dwg.object && dwg.num_objects)
      {
        BITCODE_BL i;
        BITCODE_BL n = dwg.num_objects;
        for (i = 0; i < n; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];

            /* Oracle: dwg_obj_is_control must be a stable, self-consistent
               predicate for a given object. Any correct implementation
               returns the same answer on two back-to-back calls with no
               intervening mutation. A fix that corrupts object state while
               reorganising ownership could violate this. */
            int c1 = dwg_obj_is_control (obj);
            int c2 = dwg_obj_is_control (obj);
            if ((!!c1) != (!!c2))
              {
                fprintf (stderr,
                         "[oracle:is_control_unstable] obj %u: %d vs %d\n",
                         (unsigned)i, c1, c2);
                abort ();
              }

            if (c1)
              {
                /* Free control objects now via the public per-object API.
                   This reaches dwg_free_object through a route dwg_free's
                   first loop never takes. dwg_free's second loop will then
                   skip-or-revisit; the key work is that the field refs that
                   alias object_ref[] are freed here, and dwg_free's global
                   object_ref loop is the second-free site. */
                dwg_free_object (obj);
                /* Mark as handled so dwg_free's control loop does not
                   re-free the same fields: neutralise the slot's type so
                   dwg_obj_is_control returns false and the already-freed
                   fields are not touched again by dwg_free_object.
                   (fixtype/type are public struct members.) */
                obj->fixtype = DWG_TYPE_UNUSED;
                obj->type = DWG_TYPE_UNUSED;
              }
          }
      }

    /* Finally run the full teardown. The global object_ref[] loop and the
       non-control object loop still execute here; if any of those refs
       aliased a control object's freed handle refs, this is the second
       free. */
    dwg_free (&dwg);

    return 0;
}