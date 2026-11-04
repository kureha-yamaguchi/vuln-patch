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

/* H3: dwg_new_ref / dwg_add_handleref ownership-aliasing route.
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference harness
 * does for 'AC...' input, so the recorded preR13 (AC1010) PoC remains a valid
 * seed and reaches dwg_add_Document -> dwg_add_handleref -> dwg_new_ref.
 *
 * New route: before the final dwg_free, we call the public dwg_add_handleref
 * directly on the freshly-decoded document. That re-registers handleref(s)
 * into dwg->object_ref using fuzzer-controlled handle/code/absref values.
 * This exercises the exact allocator/registration site named in the crash
 * backtrace (dwg.c:2019 / decode.c:4027) along a path the reference harness
 * never takes -- if the returned ref ends up aliased with an existing owner,
 * dwg_free's object_ref loop double-frees it.
 */

/* dwg_add_handleref and friends are declared in the public dwg.h API. */
extern Dwg_Object_Ref *dwg_add_handleref (Dwg_Data *restrict dwg,
                                          const BITCODE_RC code,
                                          const unsigned long absref,
                                          const Dwg_Object *restrict obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 4)
        return 0;

    /* Only the DWG path reaches the preR13 decode region we care about. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *) data;
    dat.size = size;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* Carve controlling fields for the handleref registration from the tail
     * of the fuzz input, leaving the full range to the fuzzer (no clamping
     * to "safe" values). */
    {
        size_t off = size >= 12 ? size - 12 : 0;
        BITCODE_RC code = (BITCODE_RC) data[off];
        unsigned long absref =
              ((unsigned long) data[off + 1])
            | ((unsigned long) data[off + 2] << 8)
            | ((unsigned long) data[off + 3] << 16)
            | ((unsigned long) data[off + 4] << 24);

        /* Register a handleref into the global object_ref array. If the
         * library hands back a ref that aliases an existing owner (the H3
         * assumption: unique ownership of the returned ref), dwg_free will
         * release the same pointer twice. */
        (void) dwg_add_handleref (&dwg, code, absref, NULL);

        /* A second registration with a different / possibly duplicate absref
         * stresses the dedup-vs-fresh-alloc decision inside dwg_new_ref. */
        if (size >= 12)
          {
            BITCODE_RC code2 = (BITCODE_RC) data[off + 5];
            unsigned long absref2 =
                  ((unsigned long) data[off + 6])
                | ((unsigned long) data[off + 7] << 8)
                | ((unsigned long) data[off + 8] << 16)
                | ((unsigned long) data[off + 9] << 24);
            (void) dwg_add_handleref (&dwg, code2, absref2, NULL);

            /* Re-add the first one too: if dedup returns the existing pointer
             * but the caller path still bumps num_object_refs elsewhere, the
             * same pointer sits in the array twice. */
            (void) dwg_add_handleref (&dwg, code, absref, NULL);
          }
    }

    /* Now walk both containers (header-var handrefs AND the object_ref loop)
     * through the real cleanup. This is the double-free surface. */
    dwg_free (&dwg);
    return 0;
}