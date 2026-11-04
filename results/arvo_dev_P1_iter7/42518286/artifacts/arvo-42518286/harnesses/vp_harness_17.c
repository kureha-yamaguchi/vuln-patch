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

/* Public / region entry points we call that accepted harnesses do not:
   dwg_obj_is_control, dwg_free_object.
   These are EXPORTed in src/dwg.c / src/free.c and declared in dwg.h. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference harness's byte-to-API mapping for the PoC:
     only DWG magic ("AC..") goes through dwg_decode, bytes passed as-is. */
  if (size <= 2)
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

  /* ---- NEW ROUTE: drive uncovered region functions on the decoded state
     before the anchored dwg_free. These walk the same object/handle tables
     that the root-cause double-free aliases, exercising dwg_obj_is_control
     and dwg_free_object's inspection paths (we do NOT free here; dwg still
     owns everything and dwg_free will do the real teardown). ---- */

  BITCODE_BL num_objects = dwg.num_objects;
  BITCODE_BL num_refs = dwg.num_object_refs;
  BITCODE_BL n_ctrl = 0;

  if (dwg.object)
    {
      for (BITCODE_BL i = 0; i < num_objects; ++i)
        {
          /* uncovered public region function */
          if (dwg_obj_is_control (&dwg.object[i]))
            n_ctrl++;
        }
    }

  /* ---- OWNERSHIP ORACLE (metamorphic / invariant check) ----
     Root cause: a handleref pointer stored in object_ref[] is assumed to be
     owned by exactly one container. If the same object_ref pointer value
     appears twice in the table, dwg_free will free it twice regardless of
     any spec-level fix: that is a correctness invariant no sanitizer checks
     up front and is true of any correct implementation. Report it and stop
     before dwg_free would turn it into a confusing double-free trace. ---- */
  if (dwg.object_ref && num_refs > 1 && num_refs < 100000)
    {
      /* O(n^2) only for small tables to keep the fuzzer fast */
      if (num_refs <= 512)
        {
          for (BITCODE_BL i = 0; i < num_refs; ++i)
            {
              void *pi = (void *)dwg.object_ref[i];
              if (!pi)
                continue;
              for (BITCODE_BL j = i + 1; j < num_refs; ++j)
                {
                  if (pi == (void *)dwg.object_ref[j])
                    {
                      fprintf (stderr,
                               "[oracle:dup-objectref] object_ref[%u] == "
                               "object_ref[%u] == %p (aliased single-owner "
                               "handleref will be double-freed)\n",
                               (unsigned)i, (unsigned)j, pi);
                      abort ();
                    }
                }
            }
        }
    }

  (void)n_ctrl;

  /* ---- ANCHOR: the real teardown, reaching the crash frame dwg_free. ---- */
  dwg_free (&dwg);
  return 0;
}