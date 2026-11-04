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

/* H1 route: drive the pre-R13 decode, then APPLY AN OWNERSHIP ORACLE over
 * dwg->object_ref[] (the single-ownership invariant the root cause violates)
 * BEFORE dwg_free runs. This calls no new "free" API, but it inspects the
 * object_ref table the way no sanitizer does, so on a FIXED build (where the
 * double-free symptom is gone) a surviving alias still fires a distinct
 * [oracle:...] signature instead of re-finding the known double-free.
 *
 * To stay on the root-cause path and away from the unrelated
 * decode_preR13_section_hdr overflow / dwg_add_Document SEGV, we only touch
 * the public decode + inspect + free sequence, and bail on inputs that are
 * not the pre-R13 ("AC10") dialect this sibling lives in.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 6)
        return 0;

    /* Anchor: keep the reference harness's bytes->API mapping exactly.
     * The library detects the DWG magic from the first bytes; we constrain
     * to the pre-R13 dialect ("AC10..") that H1 lives in so mutations stay
     * inside the right branch instead of wandering into unrelated decoders. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;
    /* pre-R13: "AC1.0" family (AC1006/AC1009/AC1010...) all map version<R_13 */
    if (!(data[2] == '1' && data[3] == '0'))
        return 0;

    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* Only interested in the pre-R13 path where header-variable handlerefs
     * alias object_ref[] entries. If the decode promoted this to R13+, skip
     * the oracle (that is H2's territory) but still free cleanly. */
    if (dwg.header.version < R_13 && dwg.object_ref && dwg.num_object_refs)
      {
        /* ORACLE: single-ownership invariant of the global object_ref table.
         * A correct implementation never stores the SAME handleref pointer
         * twice in dwg->object_ref[]; the root cause is exactly such an alias
         * (the header-variable handleref also living in object_ref), which
         * dwg_free then frees twice. We detect the alias directly, which no
         * sanitizer does, and which survives a fix that merely NULLs one copy.
         *
         * Bound the scan so per-input work stays small/fast. */
        BITCODE_BL n = dwg.num_object_refs;
        BITCODE_BL cap = n;
        if (cap > 4096)
            cap = 4096;

        for (BITCODE_BL i = 0; i < cap; ++i)
          {
            Dwg_Object_Ref *ri = dwg.object_ref[i];
            if (!ri)
                continue;
            for (BITCODE_BL j = i + 1; j < cap; ++j)
              {
                if (dwg.object_ref[j] == ri)
                  {
                    fprintf (stderr,
                             "[oracle:objref-alias] object_ref[%u] and "
                             "object_ref[%u] point to the same handleref %p "
                             "(num_object_refs=%u) -- single-ownership "
                             "invariant violated; dwg_free would double-free\n",
                             (unsigned)i, (unsigned)j, (void *)ri,
                             (unsigned)n);
                    abort ();
                  }
              }
          }
      }

    /* Then take the anchored route into the region: free drives
     * dwg_free_preR13_header_vars + the object_ref free loop. On the
     * vulnerable build this still reproduces the known double-free; on a
     * fixed build the oracle above has already fired for any surviving alias,
     * and if none survives this frees cleanly. */
    dwg_free (&dwg);
    return 0;
}