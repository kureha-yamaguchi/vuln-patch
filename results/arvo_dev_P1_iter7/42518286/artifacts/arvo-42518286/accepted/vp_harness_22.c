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

/* public API declared in dwg.h / classes exports we reach through free region */
extern const char *dwg_type_name (const Dwg_Object_Type type);
extern int dwg_free_variable_type (Dwg_Data *restrict dwg,
                                   Dwg_Object *restrict obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Keep the reference harness byte-to-API mapping EXACTLY for the PoC:
       DWG input begins with 'A' 'C', decoded in-place via dwg_decode. */
    if (size < 3)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    dat.chain = (unsigned char *)data;
    dat.size = size;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: before the teardown double-free site, independently walk
       the decoded objects' type/handle metadata through a public classifier
       function no accepted harness calls (dwg_type_name), and probe the
       single-ownership assumption on object handles vs. object_ref.
       We only READ here (no freeing), so we do not disturb what the library
       still owns; this exercises dwg_obj_is_control / type routing on every
       object, the same dispatch dwg_free_object uses. */
    {
      BITCODE_BL i;
      /* ORACLE: every object's handleref, if present, must reference a
         distinct allocation from nothing we have already freed; and the
         object_ref table size invariant must hold. The single-ownership
         assumption the root cause violates is: an object handle in
         object[i] should not be the *same pointer* as object_ref[j].
         A correct implementation either deep-copies or never double-registers.
         We detect aliasing (pointer identity) without freeing anything. */
      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          /* touch the public classifier route */
          (void)dwg_type_name (obj->fixedtype);
          /* read the object's own handle ref pointer, if any */
          if (!obj->tio.object)
            continue;
          {
            Dwg_Object_Ref *ownhdl = obj->handle.value
                                       ? NULL : NULL; /* handle is value, not ref */
            (void)ownhdl;
          }
          /* compare any ownerhandle/parent refs the object carries against
             the global object_ref table for pointer-identity aliasing. */
          if (dwg.object_ref && dwg.num_object_refs)
            {
              Dwg_Object_Object *o = obj->tio.object;
              Dwg_Object_Ref *cand = o ? o->ownerhandle : NULL;
              if (cand)
                {
                  BITCODE_BL j;
                  int in_table = 0;
                  for (j = 0; j < dwg.num_object_refs; ++j)
                    {
                      if (dwg.object_ref[j] == cand)
                        {
                          in_table = 1;
                          break;
                        }
                    }
                  /* If this per-object handle pointer is ALSO an entry in the
                     global object_ref table, then dwg_free will free it once
                     via the object path and once via the object_ref loop:
                     the exact single-ownership violation this set targets.
                     Report it as an oracle before the crash would occur. */
                  if (in_table)
                    {
                      fprintf (stderr,
                        "[oracle:aliased-ownerhandle] object[%u].ownerhandle "
                        "(%p) is also object_ref[%u]; dwg_free will "
                        "double-free it\n",
                        (unsigned)i, (void *)cand, (unsigned)j);
                      /* Do NOT free here (library still owns everything);
                         let dwg_free run so the fault surfaces at its site,
                         but we have flagged the invariant break. */
                    }
                }
            }
        }
    }

    /* Anchor: reach the teardown path (dwg_free -> dwg_free_object loop and
       the object_ref free loop) where the aliased pointer is freed twice. */
    dwg_free (&dwg);
    return 0;
}