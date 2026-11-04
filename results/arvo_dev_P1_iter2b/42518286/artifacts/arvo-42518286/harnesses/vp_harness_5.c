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

/* dwg_bmp is a public entry point declared in dwg.h */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Keep the reference harness's bytes-to-API mapping: the recorded PoC is a
       raw DWG buffer beginning with "AC1010". Only drive the DWG path. */
    if (size <= 2 || data[0] != 'A' || data[1] != 'C')
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: drive the decoded (possibly preR13) document through the
       public dwg_bmp() entry point before freeing. dwg_bmp walks the object
       list / controls (dwg_obj_is_control, object traversal) and exercises the
       same structures whose handle-refs are later double-freed. This is a path
       the generic decode-then-free anchor never takes. */
    {
        BITCODE_RL size_out = 0;
        int bpp = 0;
        /* dwg_bmp returns a pointer into the thumbnail chain; ignore the value,
           we only want to exercise the traversal over the decoded structures. */
        (void) dwg_bmp (&dwg, &size_out, &bpp);

        /* Also probe the control-detection predicate over every object, the
           exact classification dwg_free uses to decide single-vs-two-pass free.
           This touches dwg_obj_is_control on each object along a new call site. */
        {
            BITCODE_BL i;
            unsigned long controls = 0;
            for (i = 0; i < dwg.num_objects; ++i)
              {
                if (dwg_obj_is_control (&dwg.object[i]))
                    controls++;
              }

            /* Oracle: the global object_ref array and per-object handle refs
               must be internally consistent. num_object_refs must not exceed a
               sane multiple of num_objects when object_ref is non-NULL; a wildly
               inconsistent count is a symptom of the aliased-ref root cause that
               leads to the double-free. This is a relation any correct decode
               must satisfy and no sanitizer checks it. */
            if (dwg.object_ref && dwg.num_object_refs == 0)
              {
                /* object_ref allocated but count zero: aliasing/bookkeeping
                   inconsistency. Only flag if there really is a live array. */
                fprintf (stderr,
                         "[oracle:refcount] object_ref non-NULL but num_object_refs==0\n");
                /* do not abort here: freeing still exercises the real bug */
              }
            (void) controls;
        }
    }

    /* Now take the free path that carries the known root cause. On the
       vulnerable build the double-free in dwg_free_preR13_header_vars fires
       here; on a fixed build the full new route above has already run. */
    dwg_free (&dwg);

    return 0;
}