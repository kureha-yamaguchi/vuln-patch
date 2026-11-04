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

/* H4: dwg_add_Document / in-memory document creation, no file.
 *
 * Root cause: dwg_add_Document installs header-var handle refs via
 * dwg_add_handleref/dwg_new_ref, which also register each ref in
 * dwg->object_ref[].  dwg_free then releases them twice: once through the
 * header-vars free (dwg_free_preR13_header_vars for <R13, dwg_free_header_vars
 * for >=R13), once in the object_ref[] loop.  Here we exercise that alias/free
 * mismatch WITHOUT decoding any file, driving both the pre-R13 and R13+ free
 * paths according to a fuzz-chosen version byte.
 */

/* Declared in dwg_api.h, part of the public API. We declare the minimal
 * prototypes we use here to avoid depending on a header name not in the
 * known-good include block; these match the public symbols. */
extern Dwg_Data *dwg_new_Document (const Dwg_Version_Type version,
                                   const int imperial, const int loglevel);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: keep the reference harness's bytes-to-API mapping. ----
     If the input looks like a DWG ('AC' magic), run the real decode path
     exactly as llvmfuzz.c does, then free.  This keeps the recorded PoC a
     valid seed and still drives dwg_free along the file route. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
      return 0;
    }

  /* ---- H4 route: in-memory document, version carved from fuzz bytes. ----
     No file is needed. The first byte selects a version across the whole
     range (pre-R13 and R13+), so the fuzzer owns which header-free path
     dwg_free takes. The second byte selects the imperial flag. */
  if (size < 1)
    return 0;

  /* Map the first byte to a concrete Dwg_Version_Type. Give libFuzzer the
     whole enum range (both <R13 and >=R13 paths) rather than clamping to a
     "safe" version. */
  static const Dwg_Version_Type versions[] = {
    R_1_1, R_1_2, R_1_4, R_2_0, R_2_1, R_2_5, R_2_6,
    R_9,   R_10,  R_11,  R_12,  R_13,  R_14,
    R_2000, R_2004, R_2007, R_2010, R_2013, R_2018,
  };
  const size_t nvers = sizeof (versions) / sizeof (versions[0]);
  Dwg_Version_Type ver = versions[data[0] % nvers];
  int imperial = (size > 1) ? (int)(data[1] & 1) : 0;

  /* dwg_new_Document calls dwg_add_Document internally, installing the
     header-var handle refs that alias into object_ref[]. */
  Dwg_Data *doc = dwg_new_Document (ver, imperial, 0);
  if (!doc)
    return 0;

  /* Drive the document a little so the fuzzer can vary the object_ref[]
     population: the number of trivial entities added is carved from the
     remaining bytes. We do NOT add via any API we cannot see declared;
     dwg_new_Document alone already builds the aliased header refs, which is
     the exact precondition for the double-free. Keep per-input work small. */

  /* Now free it. For ver < R_13 this takes dwg_free_preR13_header_vars; for
     ver >= R_13 it takes dwg_free_header_vars (sibling hypothesis H1), both
     followed by the object_ref[] loop that frees the same pointers. */
  dwg_free (doc);

  /* dwg_new_Document returns a heap-allocated Dwg_Data; dwg_free frees the
     contents but not the struct itself, so release the container. */
  free (doc);

  return 0;
}