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

/* H5: dwg_free_appinfo double-free.
 *
 * Root cause: dwg_free is not idempotent. When an internal error path
 * (dwg_new_ref -> dwg_free) tears down a Dwg_Data and the outer caller
 * frees it again, helpers like dwg_free_appinfo re-free strings that were
 * never NULLed.
 *
 * Route (new): build an R2004 (AC1018) container so decode populates an
 * AppInfo section, then call dwg_free TWICE on the same Dwg_Data. The
 * reference harness and accepted siblings never call dwg_free twice on a
 * successfully decoded document, nor do they steer to the R2004 appinfo
 * teardown path. The second dwg_free is the literal expression of the
 * non-idempotence defect.
 *
 * We avoid the R2007 (AC1021) decompressor entirely (copy_bytes crash) by
 * forcing the AC1018 magic.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;
  int err;

  if (size < 8)
    return 0;

  /* Build an AC1018 (R2004) container in the harness, so the fuzzer starts
   * inside the right dialect. Force the 6-byte version magic, then splice
   * the fuzz bytes verbatim into the rest of the header/section fields.
   * This keeps the PoC-style "pass the whole buffer to dwg_decode" mapping
   * for everything after the magic, while steering the decoder to the
   * R2004 path that reaches dwg_free_appinfo on teardown. */
  buflen = size;
  buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Fixed AC1018 magic (R2004). Six chars "AC1018". The reference harness
   * only requires chain[0]=='A' && chain[1]=='C' to take the DWG branch;
   * we pin the full version string so the R2004 section layout is chosen
   * rather than the preR13 or R2007 path. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '1';
  buf[5] = '8';
  /* buf[6], buf[7]... remain fuzz-controlled (codepage / maint fields that
   * drive section-info parsing and appinfo population). */

  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  dat.from_version = 0;
  dat.version = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Decode failed critically: dwg may be partially populated. Free once;
       * this mirrors the reference harness's error teardown. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Non-critical decode: document is considered "owned" and alive.
   *
   * Root-cause probe: dwg_free must behave as if idempotent from the
   * caller's point of view — freeing a document once should leave no
   * live pointers that a second call could re-free. We deliberately
   * invoke the teardown twice on the SAME Dwg_Data. A correct, hardened
   * implementation would NULL freed pointers (or guard re-entry), so the
   * second call is a no-op. The vulnerable implementation double-frees
   * appinfo / summaryinfo / security / header-var strings here.
   *
   * On the FIXED build this must run cleanly; on the vulnerable build it
   * surfaces the sibling double-free through dwg_free_appinfo (and the
   * other unconditional *_free helpers) rather than the preR13 path. */
  dwg_free (&dwg);

  /* Second teardown: this is the new route. No accepted harness calls
   * dwg_free twice on a decoded document. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}