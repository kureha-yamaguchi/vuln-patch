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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Mirror the reference harness's bytes-to-API mapping: raw (data,size)
       handed straight to the DWG decoder when it looks like a DWG file
       ("AC...").  This keeps the recorded PoC a valid seed. */
    if (size < 6)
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

    /* H7 route: drive dwg_free_object directly, the same way dwg_free's
       first loop does, but under harness control.  This frees the handles
       carried by non-control objects while dwg->object_ref still aliases
       them -- the object-level counterpart of the header-vars double-free.
       These calls (dwg_obj_is_control / dwg_free_object on individual
       objects before the global dwg_free) are the new route no accepted
       harness takes. */
    {
        BITCODE_BL i;
        BITCODE_BL n = dwg.num_objects;

        /* Oracle: object_map / object array consistency.  If object_ref
           claims more refs than the number of objects can plausibly back
           while object itself is NULL, the decode produced an inconsistent
           container that any correct implementation would not. */
        if (dwg.num_objects && dwg.object == NULL)
          {
            fprintf (stderr,
                     "[oracle:obj-null] num_objects=%u but object array NULL\n",
                     (unsigned)dwg.num_objects);
            abort ();
          }

        for (i = 0; i < n && dwg.object; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];
            /* Only free the non-control objects here, exactly as the first
               loop of dwg_free does.  dwg_free's own first loop will then
               skip these (it re-checks dwg_obj_is_control), but it still
               walks dwg->object_ref, so an aliased handle freed here is the
               sibling double-free we are probing. */
            if (!dwg_obj_is_control (obj))
              {
                dwg_free_object (obj);
                /* mark as consumed so dwg_free's loop does not touch the
                   freed object's innards a second time; the aliasing we are
                   after lives in object_ref, not in a re-walk of this slot. */
                obj->tio.object = NULL;
                obj->tio.entity = NULL;
              }
          }
    }

    /* Finish teardown through the real public free path; this walks
       dwg->object_ref and the control objects, where the aliased handle
       pointers freed above may be freed a second time. */
    dwg_free (&dwg);

    return 0;
}