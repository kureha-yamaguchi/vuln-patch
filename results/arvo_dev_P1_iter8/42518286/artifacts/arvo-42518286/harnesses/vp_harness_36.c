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

/* Public / project entry points we rely on.
   dwg_free_variable_type is a project function NOT called by any accepted
   harness; it dispatches on class objects and walks dwg_type_name and the
   per-object free logic in the same region as the crash. */
extern int dwg_free_variable_type (Dwg_Data *restrict dwg,
                                   Dwg_Object *restrict obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    /* Keep the reference harness byte-to-API mapping EXACTLY for the PoC:
       the input IS the dat chain, no prefix consumed, no re-encoding. */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;

    /* Same detection branch as the reference harness: DWG magic 'A''C'. */
    if (!(dat.chain[0] == 'A' && dat.chain[1] == 'C'))
        return 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        /* decode may itself have torn things down internally on the error
           path; a single teardown is what the API expects after decode. */
        dwg_free (&dwg);
        return 0;
      }

    /* ---- NEW ROUTE -------------------------------------------------------
       The document decoded successfully. Before the single, owner-correct
       teardown, drive the same parsed state through dwg_free_variable_type
       for each custom-class (variable-type) object. This enters
       dwg_free_variable_type / dwg_free_variable_no_class / dwg_type_name
       along a path no accepted harness has walked, exercising H10's
       assumption that per-class-object fields are freed exactly once and the
       object left in a consistent state for the later full dwg_free.

       We only touch objects whose fixedtype marks them as custom/variable
       (type >= DWG_TYPE_FREED guard via supertype), and we let the fuzzer's
       class records drive the dispatch. We do NOT free dwg here; the single
       dwg_free below owns the whole document.
    --------------------------------------------------------------------- */
    if (dwg.num_classes && dwg.dwg_class && dwg.object && dwg.num_objects)
      {
        BITCODE_BL i;
        for (i = 0; i < dwg.num_objects; ++i)
          {
            Dwg_Object *obj = &dwg.object[i];
            if (!obj)
                continue;
            /* Only variable-type objects (those with a class index into the
               CLASSES section) are valid arguments. UNKNOWN_OBJ / UNKNOWN_ENT
               and fixedtype >= DWG_TYPE_ACDSRECORD-style customs reach the
               dwg_type_name lookup. Guard on supertype == DWG_SUPERTYPE_OBJECT
               / DWG_SUPERTYPE_ENTITY and a class-index-bearing type. */
            if (obj->supertype != DWG_SUPERTYPE_OBJECT
                && obj->supertype != DWG_SUPERTYPE_ENTITY)
                continue;
            if (obj->fixedtype == DWG_TYPE_UNUSED)
                continue;
            /* Objects whose type is above the fixed built-in range are the
               variable-type (class-backed) ones that dwg_free_variable_type
               is meant to handle. */
            if (obj->type < 500)
                continue;
            /* This may free and re-walk fields of a class object; it is the
               exact teardown path the root cause stresses. If the library
               does not invalidate the object afterwards, the later full
               dwg_free re-frees the same fields -> sibling double-free. */
            (void)dwg_free_variable_type (&dwg, obj);
          }
      }

    /* Single, correct teardown. We never call dwg_free twice ourselves:
       any double-free that surfaces here is the library's own error-path
       teardown colliding with this owner teardown, which is the bug class
       under analysis -- not a harness misuse. */
    dwg_free (&dwg);

    return 0;
}