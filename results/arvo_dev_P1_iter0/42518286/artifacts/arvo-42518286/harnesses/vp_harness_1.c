/*****************************************************************************/
/* libFuzzer harness: sibling-bug probe for the double-free rooted in       */
/* dwg_free -> dwg_free_preR13_header_vars (preR13 / <R_13 header vars).     */
/*                                                                           */
/* Root cause: a handle reference created during preR13 decode is stored in  */
/* a place whose pointer is also held by object_ref (or a header var), and   */
/* dwg_free frees it twice.  The crash is only reachable for pre-R13         */
/* (dwg->header.version < R_13) DWG inputs, i.e. "AC1010"-class headers.     */
/*                                                                           */
/* Strategy: anchor on the exact same bytes->API mapping as the reference    */
/* harness (feed (data,size) straight to dwg_decode for "AC.." inputs), then */
/* EXPLORE by driving the decoded Dwg_Data through dwg_free along additional  */
/* paths the reference harness does not exercise: a re-entrant second        */
/* dwg_free attempt is avoided (that would be a trivial double free of our   */
/* own making); instead we re-decode the same bytes into a fresh Dwg_Data    */
/* and free both, exercising the free path twice from independent decodes,   */
/* and we poke control/object classification along the way.                  */
/*****************************************************************************/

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

/* dwg_obj_is_control is a public EXPORT in dwg.c; declare in case the
   installed header does not expose it directly. */
extern int dwg_obj_is_control (const Dwg_Object *obj);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness's format gate: only DWG ("AC..") inputs
       reach dwg_decode -> decode_preR13 -> dwg_free_preR13_header_vars. */
    if (size <= 2)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* ---- Pass 1: anchor exactly like the reference harness ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data; /* no re-encoding, no length prefix */
        dat.size = size;

        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* Touch the control/object classification used inside dwg_free's
               two-phase object free loop, to drive those branches with the
               real decoded state before freeing. */
            BITCODE_BL i;
            for (i = 0; i < dwg.num_objects; ++i)
              {
                (void)dwg_obj_is_control (&dwg.object[i]);
              }
          }

        /* dwg_free runs regardless of decode result (just like the reference
           harness, which frees on both success and critical-error paths).
           This is the path into dwg_free_preR13_header_vars for <R_13. */
        dwg_free (&dwg);
    }

    /* ---- Pass 2: independent fresh decode of the SAME bytes ----
       A second, independent decode+free. If the double-free stems from the
       decode populating aliased pointers deterministically, this exercises
       the same free path again from a clean slate (not a re-free of pass 1's
       already-freed memory, so any crash here is a genuine sibling, not an
       artifact of calling dwg_free twice on one object). */
    {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };

        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = (unsigned char *)data;
        dat2.size = size;

        if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
          {
            /* no-op probe of the version gate that selects the preR13 free */
            (void)dwg2.header.version;
          }
        dwg_free (&dwg2);
    }

    return 0;
}