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
 * Route: build an R2004 (AC1018) container so dwg_decode takes the
 * R13_R2000/R2004 path (NOT the R2007 AC1021/AC1024 decompression path that
 * owns the unrelated copy_bytes stack overflow). After decode, the dwg_free
 * teardown unconditionally runs dwg_free_appinfo, which frees appinfo strings
 * without NULLing them. We invoke dwg_free a SECOND time on the same Dwg_Data
 * to probe whether that teardown is idempotent -- the root cause shared with
 * the PoC's internal-then-external double dwg_free.
 *
 * The fuzzer owns everything after the fixed magic: the header fields and the
 * section directory / AppInfo bytes are carved straight from the input so the
 * controlling values (section addresses, counts, appinfo string pointers) span
 * the full range.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Fixed R2004 magic -- keeps us out of the R2007 decompressor. */
  static const char magic[] = "AC1018";
  const size_t HDR = 6;

  if (size < 16)
    return 0;

  /* Reject anything that would re-select another dialect: we want the decoder
   * to commit to the R2004 path. The library dispatches on the leading magic,
   * which we fix below, so the fuzz bytes only steer the sub-fields. */

  /* Build an in-memory container: fixed magic followed by the fuzzed payload
   * spliced into the fields that matter (version id byte, maintenance,
   * codepage, section directory addresses/counts, and the AppInfo section). */
  size_t total = HDR + size;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;

  memcpy (buf, magic, HDR);
  /* Give libFuzzer the whole range of the post-magic header + section bytes. */
  memcpy (buf + HDR, data, size);
  buf[total] = '\0';

  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* decode failed hard; decoder may already have torn parts down. Match the
       * reference harness: one cleanup free. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: drive the teardown twice on the same decoded document.
   * The first dwg_free runs dwg_free_appinfo (and the other dwg_free_* helpers)
   * which free pointers without clearing them. The second dwg_free, mirroring
   * the internal-error-path-plus-external-cleanup sequence of the root cause,
   * re-walks the same header_vars / appinfo / summaryinfo / security teardown.
   * On a correct (idempotent) implementation nothing double-frees. */
  dwg_free (&dwg);
  dwg_free (&dwg);

  free (buf);
  return 0;
}