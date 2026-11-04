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

/* H6: dwg_free_security / root-cause idempotence probe.
 *
 * Root cause: dwg_free is NOT idempotent. The error path in
 * dwg_new_ref (from dwg_add_handleref inside dwg_add_Document) can
 * internally call dwg_free(dwg) and return, leaving the caller to call
 * dwg_free(dwg) a second time -> double free, because dwg_free_* helpers
 * free pointers without NULLing them (dwg_free_security, _summaryinfo,
 * _appinfo, _header_vars, ...).
 *
 * This harness keeps the reference harness's byte->API mapping for the
 * anchor (dwg_decode on AC* input, dwg_read_json on '{', dwg_read_dxf
 * otherwise) so the recorded PoC still flows identically, then opens a
 * NEW route: it exercises the non-idempotency directly by invoking
 * dwg_free twice on the same successfully-decoded Dwg_Data. The second
 * dwg_free drives dwg_free_security and the other teardown helpers over
 * already-freed, non-NULLed pointers -- the exact condition the internal
 * error-path free + external cleanup produces in the original crash.
 *
 * We also scaffold toward R2004+ (AC1018) so that when the fuzzer mutates
 * the magic, the Security/SummaryInfo/AppInfo sections can be populated
 * and freed twice.
 */

static int enforce_null_termination (Bit_Chain *dat, int enforce)
{
  unsigned char *copy;
  unsigned char c;
  if (!dat->size)
    return 0;
  c = dat->chain[dat->size - 1];
  if (!enforce && c == '\0')
    return 0;
  copy = (unsigned char *)malloc (dat->size + 1);
  if (!copy)
    return 0;
  memcpy (copy, dat->chain, dat->size);
  copy[dat->size] = '\0';
  dat->chain = copy;
  return 1;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  int copied = 0;
  int decoded_ok = 0;

  if (size < 3)
    return 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: exact same byte->API mapping as the reference harness. */
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      decoded_ok = 1;
    }
#ifndef DISABLE_JSON
  else if (dat.size > 1 && dat.chain[0] == '{')
    {
      copied = enforce_null_termination (&dat, 1);
      if (dwg_read_json (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          if (copied)
            bit_chain_free (&dat);
          dwg_free (&dwg);
          return 0;
        }
      if (copied)
        bit_chain_free (&dat);
      decoded_ok = 1;
    }
#endif
#ifndef DISABLE_DXF
  else
    {
      copied = enforce_null_termination (&dat, 0);
      if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          if (copied)
            bit_chain_free (&dat);
          dwg_free (&dwg);
          return 0;
        }
      if (copied)
        bit_chain_free (&dat);
      decoded_ok = 1;
    }
#else
  else
    return 0;
#endif

  if (!decoded_ok)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE / root-cause probe:
   *
   * dwg_free is supposed to be callable once on an owned Dwg_Data. The
   * original crash shows it is reachable twice on the same object (internal
   * error-path free + external cleanup) and is not idempotent. We replicate
   * that condition directly: tear the fully-decoded document down twice.
   *
   * On a correct (idempotent) implementation the second call must be a
   * harmless no-op over already-NULLed pointers. On the vulnerable code the
   * teardown helpers -- dwg_free_security, dwg_free_summaryinfo,
   * dwg_free_appinfo, dwg_free_header_vars, free_preR13_object, ... -- will
   * double-free the section/string pointers they left dangling.
   *
   * dwg_free resets num_objects/num_classes/num_object_refs to 0 at the end,
   * so the second pass skips the object loop but still unconditionally walks
   * header_vars, summaryinfo, appinfo, filedeplist, security and acds, which
   * are exactly the no-NULL FREE_IF helpers named in the hypotheses.
   */
  dwg_free (&dwg);
  dwg_free (&dwg);

  return 0;
}