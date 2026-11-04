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

/* H5: dwg_free_appinfo double-free via non-idempotent dwg_free.
 *
 * Root cause: dwg_free is not idempotent. The *_free helpers (here
 * dwg_free_appinfo) FREE_IF their string/pointer members without
 * NULLing them, so a second dwg_free on the same Dwg_Data double-frees.
 *
 * Anchor: feed (data,size) to dwg_decode exactly like the reference
 * harness (raw Bit_Chain, no re-encoding, no length prefix), so the
 * recorded PoC is a valid seed.
 *
 * New route: after a successful (non-critical) decode, invoke dwg_free
 * TWICE on the same Dwg_Data. The reference harness and every accepted
 * harness only call dwg_free once per Dwg_Data; the second call drives
 * the un-NULLed teardown pointers (appinfo, summaryinfo, security,
 * header_vars, object_ref, ...) back through dwg_free_appinfo et al.
 * This is the direct test of the stated root cause (non-idempotence),
 * a path no accepted harness exercises.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 3)
    return 0;

  /* Reference-harness byte-to-API mapping: only DWG inputs reach the
     dwg_decode -> dwg_free teardown path we care about. Match its gate
     exactly (chain[0]=='A' && chain[1]=='C'). */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: same call the reference harness makes on DWG input. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* reference harness frees once on the critical path */
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: non-idempotent teardown.
     First dwg_free performs the normal cleanup, freeing (without
     clearing) header_vars / appinfo / summaryinfo / security / acds /
     object_ref members. The second dwg_free walks the same, now-stale,
     Dwg_Data and re-frees the same pointers -> the double-free this
     whole set is built around, exercised through dwg_free_appinfo and
     its sibling helpers rather than only the preR13 error path. */
  dwg_free (&dwg);
  dwg_free (&dwg);

  return 0;
}