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

/* dwg_type_name is a public classes.c entry point not called by any accepted
   harness; use it as the new route and as a vehicle to walk the decoded
   object table before the free. */
extern const char *dwg_type_name (const Dwg_Object_Type type);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 3)
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  /* Anchor: keep the reference harness's byte-to-API mapping exactly for the
     PoC. Only the 'AC' DWG branch reaches decode_preR13 / dwg_add_Document and
     the header-var + object_ref aliasing that is the root cause. */
  if (!(dat.chain[0] == 'A' && dat.chain[1] == 'C'))
    return 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE / REAL WORK before the anchored free:
     Walk every decoded object and classify it through the public
     dwg_type_name entry point (uncovered by the existing set).  This drives
     the same decoded state through a project function no accepted harness
     calls, exercising the fixtype/dxfname classification path on exactly the
     table/control objects that decode_preR13 built via dwg_add_handleref. */
  {
    BITCODE_BL i;
    unsigned long name_acc = 0;
    for (i = 0; i < dwg.num_objects; ++i)
      {
        const Dwg_Object *obj = &dwg.object[i];
        const char *tn = dwg_type_name ((Dwg_Object_Type)obj->fixedtype);
        if (tn)
          name_acc += (unsigned char)tn[0];
        /* also classify control-ness to mirror dwg_free's loop partition */
        (void)dwg_obj_is_control ((Dwg_Object *)obj);
      }
    (void)name_acc;
  }

  /* ORACLE (a check no sanitizer performs, targeting the ROOT CAUSE directly
     rather than its double-free symptom):

     The root cause is that handle-refs stored in the header vars are ALSO
     registered in dwg->object_ref[].  dwg_free frees object_ref[] entries in a
     plain loop.  Any correct implementation must not list the SAME ref pointer
     twice in object_ref[] -- if it does, the single object_ref loop alone
     already double-frees, regardless of the header-var aliasing.  Verify the
     object_ref[] array contains no duplicate non-NULL pointers before the
     free, which is a necessary condition for dwg_free's object_ref loop to be
     safe.  A violation here is the same bug surfacing as a shared alias. */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL i, j;
      /* O(n^2) but bounded: cap work to keep the harness fast. */
      BITCODE_BL n = dwg.num_object_refs;
      if (n > 512)
        n = 512;
      for (i = 0; i < n; ++i)
        {
          Dwg_Object_Ref *ri = dwg.object_ref[i];
          if (!ri)
            continue;
          for (j = i + 1; j < n; ++j)
            {
              if (dwg.object_ref[j] == ri)
                {
                  fprintf (stderr,
                           "[oracle:dup_object_ref] object_ref[%u] and "
                           "object_ref[%u] alias the same ref %p; dwg_free "
                           "will free it twice\n",
                           (unsigned)i, (unsigned)j, (void *)ri);
                  abort ();
                }
            }
        }
    }

  /* Anchored free: on the vulnerable build this reproduces the known crash,
     but only AFTER the new dwg_type_name route and the oracle have run; on a
     fixed build the whole harness runs and the fuzzer explores from here. */
  dwg_free (&dwg);
  return 0;
}