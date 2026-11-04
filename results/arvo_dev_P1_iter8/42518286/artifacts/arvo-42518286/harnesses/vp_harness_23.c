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

/* New route: construct a Document via the public dwg_add_Document entry point
 * (the same frame named in the PoC allocation stack at dwg_api.c:22338),
 * drive it through dwg_encode into an output buffer, then tear it down.
 * This reaches dwg_free via a construct->encode->free path across many
 * dialects (R13..R2018), exercising dwg_free_header_vars / summaryinfo /
 * appinfo / security / acds that the decode-only harnesses never touch.
 *
 * The PoC-anchor branch still feeds the raw bytes to dwg_decode exactly as
 * the reference harness does, so the seed reaches the preR13 path. */

static const Dwg_Version_Type versions[] = {
  R_13, R_14, R_2000, R_2004, R_2007, R_2010, R_2013, R_2018,
  R_11, R_10, R_9, R_2_6, R_1_4
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 2)
    return 0;

  /* ---- ANCHOR: keep the reference harness's byte->API mapping ---- */
  /* DWG inputs start with 'AC' -> dwg_decode, same as reference target.
     This lets the recorded PoC reach the preR13 decode path unchanged. */
  if (data[0] == 'A' && data[1] == 'C')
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
      return 0;
    }

  /* ---- NEW ROUTE: dwg_add_Document construction + encode teardown ---- */
  /* Carve a dialect selector from the fuzz bytes; give the fuzzer the full
     range so it can steer into every dwg_free_* helper variant. */
  int imperial = (int)(data[0] & 1);
  Dwg_Version_Type ver = versions[data[1] % (sizeof (versions) / sizeof (versions[0]))];

  Dwg_Data *dwg = (Dwg_Data *)calloc (1, sizeof (Dwg_Data));
  if (!dwg)
    return 0;

  /* Build a fresh document.  Internally this calls dwg_add_handleref ->
     dwg_new_ref for the seed handles; on allocation/handle failure the
     library's internal error path may call dwg_free(dwg) and return the
     same pointer, which is the root-cause teardown this set probes. */
  dwg_add_Document (dwg, imperial);

  /* Set the chosen version so the subsequent teardown dispatches into the
     matching dwg_free_* helpers (header_vars / summaryinfo / appinfo /
     security / acds) for that dialect. */
  dwg->header.version = ver;
  dwg->header.from_version = ver;

  /* Drive the constructed document through the public encoder into an
     in-memory buffer: a different region route than decode-only harnesses.
     dwg_encode populates and may re-touch header/section pointers. */
  {
    Bit_Chain out = { NULL, 0, 0, 0, 0 };
    out.version = ver;
    out.from_version = ver;
    (void)dwg_encode (dwg, &out);
    if (out.chain)
      free (out.chain);
  }

  /* Final teardown via the crash-frame function. */
  dwg_free (dwg);
  free (dwg);

  return 0;
}