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
#include "out_dxf.h"
#include "in_dxf.h"

/* H3: pre-R13 with populated table sections.
 * Route: build an 'AC1009' pre-R13 container, splice fuzz bytes into the
 * table/entity descriptor region, dwg_decode it, then drive the decoded
 * objects through dwg_free_object individually (a call/order no accepted
 * harness uses) before the final dwg_free -- exercising dwg_free_object /
 * free_preR13_object on refs that also live in object_ref[].
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Minimum so we have a header plus some controlling bytes to carve. */
    if (size < 6)
        return 0;

    /* Build the variant container in the harness: force a pre-R13 'AC1009'
     * version string so decode_preR13 / dwg_free_preR13_header_vars and the
     * pre-R13 object free paths are selected regardless of the fuzzer's
     * leading bytes. The reference harness dispatches on 'A','C', which we
     * preserve so (data,size) stays a valid seed shape. */
    size_t total = size + 6;
    unsigned char *buf = (unsigned char *)malloc (total + 1);
    if (!buf)
        return 0;

    /* 'AC1009' is the R11/R12 pre-R13 magic (header.version < R_13). */
    memcpy (buf, "AC1009", 6);

    /* Splice the entire fuzz payload after the 6-byte magic. The pre-R13
     * header holds the table section descriptors (sizes/counts/addresses)
     * and the entity section right after the version string, so the fuzzer
     * owns exactly the fields that decide whether decode_preR13 populates
     * LAYER/STYLE/LTYPE/BLOCK table records and reaches dwg_add_Document.
     * We do NOT clamp those fields -- give libFuzzer the full range. */
    memcpy (buf + 6, data, size);
    buf[total] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        /* Mirror the reference harness: still free the partially built dwg. */
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: explicitly drive each decoded object through the public
     * dwg_free_object, split by dwg_obj_is_control classification just as
     * dwg_free does internally -- but called directly here. This reaches
     * dwg_free_object / free_preR13_object (H3 target) on table-record and
     * entity refs that were created via dwg_add_handleref and are also
     * registered in dwg->object_ref[]. If those refs are aliased, freeing
     * them here and again in the object_ref[] loop of the following
     * dwg_free is the same double-free class as the PoC, at a different
     * innermost frame (dwg_free_object rather than header-var free). */
    BITCODE_BL n = dwg.num_objects;

    /* Oracle: dwg_obj_is_control must agree between the two loops below and
     * the classification dwg_free itself uses. We also sanity-check that
     * num_objects is consistent with a non-NULL object array; a correct
     * decode never reports objects without an array. */
    if (n && !dwg.object)
      {
        fprintf (stderr,
                 "[oracle:preR13-objcount] num_objects=%u but object==NULL\n",
                 (unsigned)n);
        abort ();
      }

    if (dwg.object)
      {
        /* First pass: non-control objects (same partition dwg_free uses). */
        for (BITCODE_BL i = 0; i < n; ++i)
          {
            if (!dwg_obj_is_control (&dwg.object[i]))
              dwg_free_object (&dwg.object[i]);
          }
        /* Second pass: control objects. After this the per-object refs are
         * released; the object array itself and object_ref[] are still owned
         * by dwg and will be released by dwg_free below. If the pre-R13
         * record refs are aliased into object_ref[], the subsequent
         * object_ref[] loop in dwg_free double-frees them. */
        for (BITCODE_BL i = 0; i < n; ++i)
          {
            if (dwg_obj_is_control (&dwg.object[i]))
              dwg_free_object (&dwg.object[i]);
          }
      }

    /* Finish teardown through the library's own path. This still walks the
     * object_ref[] loop and the pre-R13 header-var free -- the region where
     * the aliasing root cause lives. */
    dwg_free (&dwg);

    free (buf);
    return 0;
}