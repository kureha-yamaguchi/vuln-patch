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

#include "dwg_api.h"

/* H4: dwg_add_Document -- in-memory document creation (no file).
 *
 * Root cause under test: the header-var handle-refs installed by
 * dwg_add_Document via dwg_add_handleref/dwg_new_ref are also registered in
 * dwg->object_ref[]; dwg_free frees them once through the header-vars free and
 * again through the object_ref[] loop (double-free). This exercises the same
 * alias/free mismatch for a document built entirely in memory, across versions
 * chosen by the fuzz byte -- a path the reference harness never takes.
 */

/* A small set of version strings known to exist in this project's enum.
 * Keep this list conservative: only names already proven to resolve. */
static const Dwg_Version_Type versions[] = {
    R_1_1, R_1_2, R_1_4, R_2_0, R_2_5, R_2_6,
    R_9, R_10, R_11,
    R_13, R_14, R_2000, R_2004, R_2007, R_2010, R_2013, R_2018,
};
static const size_t nvers = sizeof (versions) / sizeof (versions[0]);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* --- Route A: in-memory document creation, version chosen by fuzz byte ---
   * This is the new route (dwg_add_Document / dwg_new_Document), run BEFORE
   * the anchored decode path so that on the fixed build the whole harness runs
   * and the fuzzer explores from here. */
  if (size >= 2)
    {
      unsigned vsel = data[0] % nvers;
      int imperial = data[1] & 1;
      Dwg_Version_Type ver = versions[vsel];

      Dwg_Data *doc = dwg_new_Document (ver, imperial, 0 /*loglevel*/);
      if (doc)
        {
          /* Add a few entities so decode-independent header/object refs exist.
           * Count driven by fuzz byte; do not clamp to a "safe" value beyond a
           * cheap ceiling for speed. */
          unsigned nents = size >= 3 ? data[2] : 0;
          if (nents > 64)
            nents = 64;

          Dwg_Object_BLOCK_HEADER *mspace = dwg_add_Document_mspace (doc);

          for (unsigned i = 0; i < nents && mspace; ++i)
            {
              /* alternate a couple of trivial entity creators driven by bytes */
              const uint8_t *p = (size > (size_t)(3 + i)) ? &data[3 + i] : NULL;
              uint8_t sel = p ? *p : (uint8_t)i;
              dwg_point_3d pt1 = { (double)(sel), (double)(sel ^ 0x5a), 0.0 };
              dwg_point_3d pt2 = { (double)(sel + 1), (double)(sel + 2), 0.0 };
              switch (sel & 3)
                {
                case 0:
                  (void)dwg_add_LINE (mspace, &pt1, &pt2);
                  break;
                case 1:
                  (void)dwg_add_POINT (mspace, &pt1);
                  break;
                case 2:
                  (void)dwg_add_CIRCLE (mspace, &pt1, (double)(sel + 1));
                  break;
                default:
                  (void)dwg_add_LINE (mspace, &pt2, &pt1);
                  break;
                }
            }

          /* Free the in-memory document: exercises dwg_free's header-vars free
           * plus object_ref[] loop for this version -- the H4 alias path. */
          dwg_free (doc);
          free (doc);
        }
    }

  /* --- Route B: anchor on the recorded PoC's own API mapping ---
   * Same bytes-to-API mapping as the reference harness so the recorded PoC
   * stays a valid seed: 'AC' magic -> dwg_decode -> dwg_free. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
    }

  return 0;
}