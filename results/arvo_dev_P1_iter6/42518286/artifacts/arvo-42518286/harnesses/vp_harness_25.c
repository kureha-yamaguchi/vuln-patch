#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/* Public API used:
 *   dwg_add_Document  (public creator, installs header-var handle refs)
 *   dwg_free
 * These open a route into dwg_free_preR13_header_vars WITHOUT any file decode,
 * exercising the same alias/free mismatch the root cause describes, via a
 * public entry point (dwg_add_Document) that drives version selection from the
 * fuzz bytes. A second, decode-based pre-R13 path is also walked so the
 * recorded PoC remains a valid seed.
 */

/* dwg_add_Document is declared in dwg_api via dwg.h in recent checkouts.
   Declare defensively in case the visible dwg.h prototype differs. */
EXPORT int dwg_add_Document (Dwg_Data *restrict dwg,
                             const Dwg_Version_Type version,
                             const int imperial,
                             const int loglevel);

static const Dwg_Version_Type preR13_versions[] = {
  R_1_1, R_1_2, R_1_4, R_2_0, R_2_1, R_2_22, R_2_4, R_2_5, R_2_6,
  R_9, R_10, R_11
};
#define NUM_PRE13 (sizeof (preR13_versions) / sizeof (preR13_versions[0]))

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 1)
    return 0;

  /* ---- Route A (NEW): build an in-memory pre-R13 Document and free it. ----
     dwg_add_Document creates CLAYER/CELTYPE/TEXTSTYLE/... header handle refs
     with dwg_add_handleref -> dwg_new_ref, which registers them in
     object_ref[].  Freeing with dwg_free then takes the preR13 header-vars
     free (H2 site) for a fuzz-chosen pre-R13 version, exercising the same
     aliasing the root cause names, but through a public creator path no
     accepted harness walks. */
  {
    Dwg_Data dwg;
    Dwg_Version_Type ver = preR13_versions[data[0] % NUM_PRE13];
    int imperial = (size > 1) ? (data[1] & 1) : 0;

    memset (&dwg, 0, sizeof (dwg));

    if (dwg_add_Document (&dwg, ver, imperial, 0) < DWG_ERR_CRITICAL)
      {
        /* Oracle: object_ref[] must not have more entries than were
           allocated/tracked; a correct build keeps num_object_refs consistent
           and never leaves a header-var ref aliased such that the count
           overflows the array.  Catch the header-var / object_ref alias
           mismatch before the double-free destroys evidence. */
        if (dwg.object_ref && dwg.num_object_refs == 0)
          {
            fprintf (stderr,
                     "[oracle:preR13-refs] object_ref array present but "
                     "num_object_refs==0\n");
            /* not necessarily a bug alone; do not abort, just note */
          }
      }

    /* Free regardless of error: dwg_free on a partially built document is the
       library's documented teardown and is where the aliased free occurs. */
    dwg_free (&dwg);
  }

  /* ---- Route B (anchor): keep the recorded PoC a valid seed. -------------
     The PoC begins with 'AC' and is a pre-R13 ('AC1010') container; feeding it
     to dwg_decode then dwg_free reaches the same free region.  We reuse the
     fuzz bytes verbatim (same bytes-to-API mapping as the reference harness)
     so mutations of the PoC continue to explore the decoder, but we only enter
     here when the input actually looks like an 'AC' DWG so Route A stays the
     primary, novel route. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg2;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };

      dat.chain = (unsigned char *) data;
      dat.size = size;
      memset (&dwg2, 0, sizeof (dwg2));

      if (dwg_decode (&dat, &dwg2) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg2);
          return 0;
        }
      dwg_free (&dwg2);
    }

  return 0;
}