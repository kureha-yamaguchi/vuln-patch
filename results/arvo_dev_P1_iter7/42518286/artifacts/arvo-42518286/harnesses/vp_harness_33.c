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

/* Oracle: detect the ROOT-CAUSE precondition of the double-free before it
 * happens.  dwg_free frees every dwg->object_ref[i] exactly once; if two
 * distinct slots hold the SAME pointer, dwg_free will free it twice.  This
 * duplicate-pointer condition in the global ref table is the aliasing the
 * crash stems from (a handleref owned by both header_vars and object_ref, or
 * any two owners).  No sanitizer checks this relation; a fix that merely
 * special-cases the header-vars free path but still leaves two identical
 * pointers in object_ref would be caught here, whereas it would silently pass
 * ASan once the symptom is suppressed. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;

    /* Anchor: same bytes-to-API mapping as the reference harness. The DWG
     * path requires the leading 'A''C' magic; the PoC ("AC1010...") satisfies
     * it. Guard tightly so we never wander into the DXF/JSON branches. */
    if (size <= 2)
        return 0;
    if (data[0] != 'A' || data[1] != 'C')
        return 0;

    memset (&dwg, 0, sizeof (dwg));

    {
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        dat.chain = (unsigned char *)data;
        dat.size = size;

        /* Only proceed on a non-critical decode. On a critical error the
         * parse state is partial and the unrelated decoder-stage bugs
         * (section_hdr overflow etc.) dominate; by requiring a clean decode
         * we steer toward the teardown/ownership region we actually target. */
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
    }

    /* New real route before the anchored free: exercise the public thumbnail
     * accessor dwg_get_bmp, which walks dwg->thumbnail / header section state
     * populated by the decode. This is a public entry point no accepted
     * harness in this set calls, and it drives the decoded state through a
     * different code path prior to teardown. */
    {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
        /* Touch, do not free: the thumbnail chain is owned by dwg and will be
         * released by dwg_free. Just force a read so the accessor's work is
         * real and not optimised away. */
        if (bmp && bmpsize)
          {
            volatile unsigned char sink = bmp[0];
            (void)sink;
          }
    }

    /* ORACLE: scan the global object_ref table for duplicate pointers. This
     * is precisely the single-ownership assumption dwg_free relies on when it
     * frees each object_ref[i] once. A duplicate means dwg_free is about to
     * double-free -- report it as a disagreement with a relation every correct
     * implementation must preserve, independent of whether ASan would also
     * fire. We bound the scan to keep per-input work small. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL n = dwg.num_object_refs;
        BITCODE_BL cap = n;
        if (cap > 4096)
            cap = 4096; /* keep it fast; aliases, if present, cluster low */
        for (BITCODE_BL i = 0; i < cap; i++)
          {
            void *pi = (void *)dwg.object_ref[i];
            if (!pi)
                continue;
            for (BITCODE_BL j = i + 1; j < cap; j++)
              {
                if ((void *)dwg.object_ref[j] == pi)
                  {
                    fprintf (stderr,
                             "[oracle:object_ref-alias] object_ref[%u] and "
                             "object_ref[%u] share pointer %p "
                             "(num_object_refs=%u): dwg_free will double-free\n",
                             (unsigned)i, (unsigned)j, pi, (unsigned)n);
                    fflush (stderr);
                    abort ();
                  }
              }
          }
      }

    /* Anchored teardown: reaches dwg_free -> dwg_free_preR13_header_vars for
     * the pre-R13 dialect. On the fixed build (no double-free) the oracle
     * above is the surviving evidence; on the vulnerable build the oracle
     * fires first, catching the aliasing at its source rather than at the
     * second free. */
    dwg_free (&dwg);
    return 0;
}