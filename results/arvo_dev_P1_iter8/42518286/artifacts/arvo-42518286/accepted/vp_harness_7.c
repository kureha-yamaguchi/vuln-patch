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

/* public/EXPORT entry points we rely on */
extern void dwg_free (Dwg_Data *dwg);
extern void dwg_free_object (Dwg_Object *obj);
extern int dwg_obj_is_control (const Dwg_Object *obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 3)
      return 0;

    /* Keep the reference harness's exact byte-to-API mapping for the PoC:
       pass (data,size) straight to dwg_decode when it looks like a DWG. */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    memset (&dwg, 0, sizeof (dwg));

    /* Only handle the DWG dialect (anchored PoC starts "AC10..").
       This is the same gate the reference harness uses. */
    if (!(dat.chain[0] == 'A' && dat.chain[1] == 'C'))
      return 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        /* On the internal-error path dwg_new_ref->dwg_free may already have
           torn down the document; the reference harness then calls dwg_free
           again, which is the double-free under study.  Reproduce that
           external cleanup here. */
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: drive the decoded document through dwg_free_object directly
       for each non-control object, exercising free_preR13_object /
       dwg_free_variable_type / dwg_free_variable_no_class on the parsed
       objects -- a path no accepted harness walks.  We deliberately free the
       object fields here, then let the outer dwg_free run its own teardown
       (summaryinfo / appinfo / security / acds).  If any of those *_free_*
       helpers (or dwg_free_object itself) fails to NULL freed pointers, the
       subsequent dwg_free double-frees them -- the same root-cause assumption
       as H4, but reached through object-level teardown. */
    {
        BITCODE_BL n = dwg.num_objects;
        BITCODE_BL i;
        /* Walk objects.  dwg_obj_is_control distinguishes control vs plain
           objects just like dwg_free's first loop. */
        for (i = 0; i < n && dwg.object; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];
            if (!dwg_obj_is_control (obj))
              {
                /* Pre-free the object's fields the same way dwg_free's first
                   loop does.  If this helper leaves dangling pointers inside
                   the object, dwg_free's second pass double-frees them. */
                dwg_free_object (obj);
              }
          }
    }

    /* Final teardown: this walks dwg_free_summaryinfo, dwg_free_appinfo,
       dwg_free_filedeplist, dwg_free_security, dwg_free_acds -- the R2004+
       section-string teardown (H4).  After our explicit dwg_free_object pass
       above, any non-idempotent helper that re-touches already-freed object
       fields or section strings will surface here. */
    dwg_free (&dwg);

    return 0;
}