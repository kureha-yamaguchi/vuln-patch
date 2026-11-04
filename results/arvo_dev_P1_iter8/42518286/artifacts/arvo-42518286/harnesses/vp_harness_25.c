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

/* H8 route: drive dwg_add_Document (public entry point, in the crash stack,
 * not called by any accepted harness) so that its internal
 * dwg_add_handleref -> dwg_new_ref failure path runs dwg_free internally.
 * We let the library own all teardown on that path and never double-free it
 * ourselves. We only call dwg_free on documents we built that did NOT go
 * through add_Document's internal failure teardown.
 *
 * We also keep the PoC byte-to-API anchor: a DWG magic buffer is fed to
 * dwg_decode exactly as the reference harness does. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 2)
    return 0;

  /* Carve a dialect selector + an "imperial" toggle from the first bytes.
   * Give the fuzzer the whole numeric range of the enum rather than clamping
   * to a known-safe dialect. */
  unsigned vsel = data[0];
  int imperial = (int)(data[1] & 1);

  /* Dwg_Version_Type numeric values span the supported dialects. Use the
   * selector modulo a conservative upper bound so add_Document is driven
   * through the whole set (preR13 .. R2018), which is what exercises the
   * different dwg_free_* teardown helpers for H8's sibling hypotheses. */
  Dwg_Version_Type version =
      (Dwg_Version_Type)(vsel % (unsigned)(R_AFTER));

  /* NEW ROUTE: build a fresh document via the public dwg_add_Document API.
   * On the preR13/handleref failure path this calls dwg_free(dwg) internally
   * and returns NULL. We detect NULL and do NOT free again -> if the library
   * is correct this is clean; if teardown left a non-idempotent state and the
   * library itself re-enters dwg_free, the double-free surfaces here along a
   * route no accepted harness walks (dwg_add_Document -> dwg_new_ref ->
   * dwg_free). */
  Dwg_Data *doc = dwg_add_Document (version, imperial, 0 /* loglevel */);

  if (doc != NULL)
    {
      /* The library handed us ownership of a live document. Tear it down once
       * through dwg_free. This reaches the version-specific dwg_free_* helpers
       * (header_vars / summaryinfo / appinfo / security / acds depending on
       * the chosen dialect) along the add_Document construction route. */
      dwg_free (doc);
      free (doc);
    }

  /* Anchor: keep the reference harness's byte-to-API mapping for the recorded
   * PoC so the seeded DWG input still reaches the decoder teardown region.
   * We only do this for DWG-magic inputs and we feed (data,size) verbatim. */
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
    }

  return 0;
}