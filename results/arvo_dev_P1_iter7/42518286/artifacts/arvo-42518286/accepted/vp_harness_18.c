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

/* New route into the region:
 *   - decode the PoC bytes the same way the reference harness does
 *     (AC1010 magic -> dwg_decode), so the recorded PoC stays valid;
 *   - then, instead of calling dwg_free generically, walk dwg->object[]
 *     and invoke the public EXPORT dwg_free_object on the CONTROL objects
 *     ourselves (dwg_obj_is_control + dwg_free_object), a teardown route
 *     no accepted harness drives;
 *   - add an ownership oracle that detects the root-cause aliasing
 *     (a handleref pointer held by more than one owner / listed twice in
 *      object_ref) BEFORE any free happens, so a fix that only suppresses
 *     the symptom is still caught.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Keep the reference harness's byte-to-API mapping for the PoC. */
    if (size <= 2)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size  = size;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* -------- ownership oracle (root-cause aliasing detector) -------- */
    /* The root cause: a handleref allocation is owned by more than one
     * container.  The most direct observable form is the same pointer
     * appearing twice in the global object_ref[] table, which guarantees
     * the free loop in dwg_free will free it twice.  Report that here,
     * before any teardown, so even a build that reorders/suppresses the
     * free-time double-free is still flagged. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL n = dwg.num_object_refs;
        /* bound the scan so per-input work stays small/fast */
        BITCODE_BL scan = n > 4096 ? 4096 : n;
        for (BITCODE_BL i = 0; i < scan; ++i)
          {
            void *pi = (void *)dwg.object_ref[i];
            if (!pi)
              continue;
            for (BITCODE_BL j = i + 1; j < scan; ++j)
              {
                if ((void *)dwg.object_ref[j] == pi)
                  {
                    fprintf (stderr,
                             "[oracle:dup-object_ref] object_ref[%u] and "
                             "object_ref[%u] alias the same handleref %p "
                             "(num_object_refs=%u) -> double-free on free\n",
                             (unsigned)i, (unsigned)j, pi, (unsigned)n);
                    abort ();
                  }
              }
          }
      }

    /* -------- new teardown route: public dwg_free_object on controls ----
     * dwg_free walks dwg->object[] and frees non-control then control
     * objects via dwg_free_object.  No accepted harness drives
     * dwg_free_object directly.  We free the CONTROL objects ourselves
     * through the public EXPORT entry (dwg_obj_is_control + dwg_free_object)
     * so the crash region is entered along a route dwg_free's generic loop
     * does not take on its own in these harnesses. */
    if (dwg.object && dwg.num_objects)
      {
        BITCODE_BL nobj = dwg.num_objects;
        for (BITCODE_BL i = 0; i < nobj; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];
            if (dwg_obj_is_control (obj))
              {
                dwg_free_object (obj);
                /* mark as freed so dwg_free's control loop won't touch it:
                 * zero the type so dwg_obj_is_control reports false and the
                 * handle/tio are cleared. */
                memset (obj, 0, sizeof (*obj));
              }
          }
      }

    /* Let the library finish teardown of everything it still owns.
     * The remaining object_ref[] aliasing (the actual root cause) is
     * freed here along the normal path. */
    dwg_free (&dwg);

    return 0;
}