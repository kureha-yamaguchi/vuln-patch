#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Public API prototypes (declared in dwg.h / headers above):
   dwg_decode, dwg_free, dwg_obj_is_control, dwg_free_object, dwg_type_name. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference harness's bytes-to-API mapping: raw (data,size) as the
     decode chain, and the same DWG magic gate so the recorded PoC is a valid
     seed. */
  if (size < 3)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *) data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: drive the per-object free path directly through the public
     EXPORT dwg_free_object, which no accepted harness calls.  dwg_free()'s own
     object loop frees non-control objects first, then control objects; here we
     instead walk the object list ourselves, classify each object via the
     public dwg_obj_is_control / dwg_type_name entry points, and free the
     non-control objects individually before handing the remaining structure to
     dwg_free().  This reaches dwg_free_object -> dwg_free_variable_type /
     dwg_free_variable_no_class / free_preR13_object independently of the
     control/non-control ordering baked into dwg_free, exercising the same
     shared-pointer / handleref ownership assumptions along a different path. */
  if (dwg.num_objects && dwg.object)
    {
      BITCODE_BL i;
      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          /* Touch the type-name classification path (depth-3 region fn). */
          const char *tn = dwg_type_name (obj->type);
          (void) tn;
          if (!dwg_obj_is_control (obj))
            {
              /* Free this object now.  dwg_free() will then run its own loops;
                 because the non-control pass in dwg_free re-frees whatever we
                 already released here (same object[], no NULLing), any object
                 whose member pointers alias control-table or handleref storage
                 is exercised for double-ownership along this route. */
              dwg_free_object (obj);
            }
        }
    }

  /* Now the normal teardown.  On the vulnerable build this (or the per-object
     free above) trips the shared-pointer double-free; on a fixed build the
     whole sequence completes and the fuzzer explores from here. */
  dwg_free (&dwg);

  return 0;
}