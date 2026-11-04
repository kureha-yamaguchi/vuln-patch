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

/* H6: dwg_free_security — R2004+ (AC1018) DWG with AcDb:Security section.
 *
 * Root cause under test: dwg_free is NOT idempotent. The error path inside
 * dwg_new_ref/dwg_add_handleref tears down the whole Dwg_Data with dwg_free
 * and returns, but leaves freed pointers non-NULL. A second dwg_free then
 * double-frees. For R2004+ files the unconditional teardown helpers
 * dwg_free_security / dwg_free_summaryinfo / dwg_free_appinfo free their
 * TU/TV strings without NULLing them.
 *
 * New route vs. prior harnesses:
 *   - forces the AC1018 (R2004) decode branch, not the preR13 PoC path;
 *   - after a successful decode, invokes dwg_free TWICE on the same Dwg_Data,
 *     directly exercising the non-idempotency the fix must address, driving
 *     execution into dwg_free_security / dwg_free_appinfo / dwg_free_acds
 *     on the second pass.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t total;

  if (size < 8)
    return 0;

  /* Build the R2004+ container in the harness so the decoder takes the
   * R2004 (AC1018) branch regardless of the fuzzer's first bytes.
   * We splice the fuzz payload after a fixed AC1018 magic so section
   * addresses, counts, the SummaryInfo/AppInfo/Security fields and the
   * crypto_name/password strings are all carved from the fuzz bytes. */
  total = 6 + size;
  buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;

  /* Fixed version magic selecting the R2004 decode path. */
  memcpy (buf, "AC1018", 6);
  /* The fuzzer owns everything after the magic: section map, SummaryInfo,
   * AppInfo and AcDb:Security (crypto_name / password) fields. */
  memcpy (buf + 6, data, size);
  buf[total] = '\0';

  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Critical-failure cleanup: matches the reference harness. A single
       * free here is the only safe call on a partially-built doc. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Oracle for the non-idempotency root cause:
   * dwg_free must be a complete, self-consistent teardown. After a
   * successful decode we free once. If any security/appinfo/summaryinfo
   * string was populated, this first dwg_free releases it. A correct,
   * idempotent-or-NULLing implementation must then survive a second
   * dwg_free with no double-free. This second call is the new route into
   * dwg_free_security / dwg_free_appinfo / dwg_free_acds that no accepted
   * harness takes. On the fixed build it must complete cleanly; on the
   * vulnerable build it double-frees the security/appinfo strings. */
  dwg_free (&dwg);
  dwg_free (&dwg);

  free (buf);
  return 0;
}