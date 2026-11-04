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
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

/*
 * Sibling-route harness for the dwg_free double-free root cause.
 *
 * Root cause: preR13 decode (decode_preR13 -> dwg_add_Document ->
 * dwg_add_handleref -> dwg_new_ref) stores pointers that end up
 * duplicated into the preR13 header vars, so dwg_free frees them twice.
 *
 * The accepted harnesses already drive dwg_decode + dwg_free directly.
 * This one opens a NEW route: after a successful preR13 decode we walk
 * the decoded objects and query dwg_obj_is_control() / dwg_type_name()
 * (uncovered functions) before letting dwg_free run its teardown. That
 * exercises the same control-vs-noncontrol classification that dwg_free
 * itself uses to decide free order, from a different call site, and then
 * reaches the crash region through the real teardown path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size <= 2)
      return 0;

    dat.chain = (unsigned char *)data;
    dat.size = size;
    memset (&dwg, 0, sizeof (dwg));

    /* Same bytes-to-API mapping as the reference harness: DWG path. */
    if (!(dat.chain[0] == 'A' && dat.chain[1] == 'C'))
      return 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: classify every decoded object via the public API before
       teardown. dwg_obj_is_control and dwg_type_name are uncovered and are
       exactly the predicates dwg_free uses to order its frees. Driving them
       here from a separate call site exercises the same state the double-free
       depends on, and can surface an oracle mismatch on inconsistent objects. */
    {
      BITCODE_BL i;
      for (i = 0; i < dwg.num_objects; ++i)
        {
          Dwg_Object *obj = &dwg.object[i];
          int is_control = dwg_obj_is_control (obj);
          const char *tn = dwg_type_name ((Dwg_Object_Type)obj->type);

          /* Oracle: a control object must have a resolvable type name.
             Any correct implementation that says "this is a control object"
             should also be able to name its type; a NULL name here means the
             classification used during free ordering is inconsistent with the
             class registry, which is precisely the kind of desync that lets a
             pointer be freed on two different ordering passes. */
          if (is_control && tn == NULL)
            {
              fprintf (stderr,
                       "[oracle:control-without-typename] obj %u type=%u "
                       "classified as control but has no type name\n",
                       (unsigned)i, (unsigned)obj->type);
              abort ();
            }
        }
    }

    /* Reach the crash region through the real teardown path. */
    dwg_free (&dwg);
    return 0;
}