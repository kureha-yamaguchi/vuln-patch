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

/* H7: dwg_free_acds via R2013/R2018 (AC1027/AC1032) decode, then dwg_free.
 *
 * Route: build an AC1027-magic container in the harness so dwg_decode takes the
 * R2004+ (R13+ teardown => dwg_free_header_vars / dwg_free_acds) path, then
 * exercise the non-idempotent dwg_free teardown. The accepted set only drove
 * preR13 (AC1010); here we start inside the R2013/R2018 dialect so the fuzzer
 * explores the AcDsPrototype / section-info teardown region.
 *
 * Oracle: dwg_free must be idempotent. After one successful dwg_free, a correct
 * implementation leaves the Dwg_Data in a state where a second dwg_free is a
 * no-op (all freed pointers NULLed, counters zeroed). We call dwg_free twice;
 * any double-free the sanitizer catches on the 2nd call is a sibling of the
 * reported bug.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough bytes to form a plausible header plus fuzz payload. */
  if (size < 16)
    return 0;

  /* Build an R2013+ container: AC1027 magic (R2013) so the R13+ teardown path
   * (dwg_free_header_vars + unconditional dwg_free_acds) is taken.
   * We splice the fuzzed bytes into the fields after the magic so the fuzzer
   * owns the section index / data / counts that steer dwg_add_handleref /
   * dwg_new_ref failures and the AcDsPrototype segment pointers. */
  size_t buflen = size + 6;
  unsigned char *buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;

  /* Fixed magic picks the dialect. Alternate between AC1027 (R2013) and
   * AC1032 (R2018) based on a carved selector byte so both ACDS-bearing
   * versions get exercised; both route through dwg_free_acds. */
  unsigned char sel = data[0];
  const char *magic = (sel & 1) ? "AC1032" : "AC1027";
  memcpy (buf, magic, 6);

  /* Remaining header/section fields come straight from the fuzz input, giving
   * libFuzzer the full range over section counts/offsets (incl. the 0xffffffff
   * values that provoke the internal error-path dwg_free). */
  memcpy (buf + 6, data, size);
  buf[buflen] = '\0';

  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the same bytes into the R2013/R2018 decode path. This may itself hit
   * the internal error-path dwg_free inside dwg_new_ref/dwg_add_handleref;
   * reaching dwg_free_acds along either arm is the goal. */
  int err = dwg_decode (&dat, &dwg);

  /* Regardless of success/failure, run the full teardown — this is the path
   * the reference harness takes. On the vulnerable build this can already
   * double-free along the ACDS/header teardown. */
  dwg_free (&dwg);

  /* Oracle: dwg_free idempotence. A correct teardown NULLs what it frees, so a
   * second dwg_free must be harmless. If the first teardown left dangling
   * pointers (the stated root cause), this second call double-frees — which is
   * exactly the sibling condition H7 targets. We only run it when decode did
   * not return a hard-critical error that might leave the struct partially
   * initialised in a way the library itself never cleans (avoid false
   * positives on inputs the library legitimately rejects early). */
  if (err < DWG_ERR_CRITICAL)
    {
      /* After a successful-ish decode the counters/pointers were populated;
       * a sane dwg_free zeroed them, so this must be a clean no-op. */
      dwg_free (&dwg);
    }

  free (buf);
  return 0;
}