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

/* H7 route: drive an R2013/R2018 (AC1027/AC1032) container into dwg_decode,
 * then exercise dwg_free idempotence (the root cause: dwg_free is not
 * idempotent; dwg_free_acds and the other helpers free without NULLing).
 *
 * Anchor: the reference harness detects DWG by chain[0]=='A' && chain[1]=='C'
 * and passes (dat.chain=data, dat.size=size) straight to dwg_decode, then
 * dwg_free on error. We preserve that mapping for the PoC and explore by:
 *   - optionally rewriting the version magic to AC1027/AC1032 so the decoder
 *     takes the R2004+/R2013+ path through dwg_free_acds/summaryinfo/appinfo;
 *   - calling dwg_free a SECOND time to probe non-idempotence directly.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* Selector byte drives which dialect we aim the bytes at.
   * We carve it from the first byte but keep the rest of the payload
   * identical, so the recorded PoC (which already begins "AC1010 ...")
   * still reaches dwg_decode unchanged when the selector picks mode 0. */
  unsigned char sel = data[0];

  /* Build a working copy so we can splice the version magic without
   * touching the caller's buffer. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  switch (sel & 3)
    {
    case 0:
      /* Anchor mode: leave the magic exactly as the fuzzer/PoC gives it.
       * The PoC "AC1010 ..." flows straight into dwg_decode here. */
      break;
    case 1:
      /* R2013 path -> dwg_free_acds (AcDsPrototype) region. */
      memcpy (buf, "AC1027", 6);
      break;
    case 2:
      /* R2018 path -> dwg_free_acds region. */
      memcpy (buf, "AC1032", 6);
      break;
    case 3:
      /* R2004 path -> dwg_free_summaryinfo / appinfo / security region. */
      memcpy (buf, "AC1018", 6);
      break;
    }

  /* Mirror the reference harness's input-format gate: it only calls
   * dwg_decode when chain[0]=='A' && chain[1]=='C'. After our splice the
   * first two bytes are 'A','C' for modes 1-3; for mode 0 we require it
   * so we take the exact same branch as the reference harness. */
  if (!(size > 2 && buf[0] == 'A' && buf[1] == 'C'))
    {
      free (buf);
      return 0;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;

  int err = dwg_decode (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* Same as reference harness on the error path. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Successful (or non-critical) decode. Now the NEW ROUTE / root-cause
   * probe: dwg_free must be idempotent in the sense that a second
   * teardown of an already-freed Dwg_Data must not double-free. The
   * internal error path in dwg_new_ref does exactly this (frees dwg and
   * returns NULL without the caller knowing), so explicitly calling
   * dwg_free twice exercises the same non-idempotency through
   * dwg_free_acds / dwg_free_summaryinfo / dwg_free_appinfo /
   * dwg_free_security for the R2004+/R2013+ dialects we spliced in. */
  dwg_free (&dwg);

  /* Second teardown: on a correct (idempotent / fully-NULLing) build this
   * is harmless; on the vulnerable build it double-frees helper-owned
   * pointers (acds segments, summaryinfo/appinfo TU strings, etc.). */
  dwg_free (&dwg);

  free (buf);
  return 0;
}