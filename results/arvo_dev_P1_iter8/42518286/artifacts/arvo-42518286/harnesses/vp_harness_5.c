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

/* H4: probe dwg_free non-idempotence, esp. dwg_free_summaryinfo teardown on
 * R2004+ (AC1018) documents. The root cause is that the internal error-path
 * dwg_free (from dwg_new_ref/dwg_add_handleref) tears down the document and
 * the outer caller frees it again -- dwg_free is not idempotent and the
 * dwg_free_* helpers (incl. dwg_free_summaryinfo) free pointers without
 * NULLing them.
 *
 * Route taken: feed the fuzz bytes to dwg_decode EXACTLY as the reference
 * harness does (same byte-to-API mapping, no prefix consumed, no re-encode),
 * which keeps the recorded PoC a valid seed. Then diverge: instead of the
 * reference's single cleanup, deliberately exercise the second dwg_free that
 * the vulnerable error path implicitly performs -- but only after the decode
 * completed WITHOUT the internal teardown, so on the fixed build the whole
 * harness runs and the fuzzer explores R2004 summaryinfo-bearing inputs.
 *
 * To force the dialect the hypothesis cares about (AC1018 + SummaryInfo) we
 * let the fuzzer mutate toward it from the PoC rather than hard-coding a
 * container; we only splice the AC1018 magic when the first bytes look like a
 * DWG magic, leaving the body (section map, summaryinfo payload, object map)
 * owned by the fuzzer.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 3)
    return 0;

  /* Keep the reference harness mapping: DWG inputs start with 'A' 'C'. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Build the dialect container in the harness: give the fuzzer a direct
   * start inside the R2004 (AC1018) path by optionally rewriting the magic.
   * One carved control byte decides whether we force AC1018 or leave the
   * magic untouched, so the PoC's own AC1010 magic survives unchanged for
   * the subset of mutations that keep that byte clear. This gives libFuzzer
   * the whole range of the version field rather than clamping it. */
  unsigned char *buf = (unsigned char *) malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* control: low bit of the 3rd byte selects forced-AC1018 dialect. */
  if (size >= 6 && (data[2] & 0x01))
    {
      /* splice the AC1018 magic into the version field; leave the rest
       * (header, section map, AcDb:SummaryInfo section, object map) to the
       * fuzzer so it can reach dwg_free_summaryinfo teardown. */
      memcpy (buf, "AC1018", 6);
    }

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: same call the reference harness makes for DWG input. On the
   * vulnerable build the PoC crashes right here along the preR13 path; on the
   * fixed build this returns and we continue into the new route below. */
  int err = dwg_decode (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* reference behaviour: free once and return. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE / ORACLE: the root cause is that dwg_free is not idempotent.
   * A correct teardown must either NULL freed pointers or be safe to call
   * again. We drive the successfully decoded document (which, for an AC1018
   * input, carries a parsed SummaryInfo and other section strings) through a
   * SECOND dwg_free -- exactly the double-free pattern the vulnerable error
   * path produces internally. This exercises dwg_free_summaryinfo and the
   * other dwg_free_* helpers a second time. If any of them double-frees, the
   * sanitizer fires here at a sibling site rather than at the PoC's
   * preR13_header_vars frame.
   *
   * After the first dwg_free, dwg_free resets num_objects/num_classes/
   * num_object_refs to 0 and NULLs object_map, so a well-behaved
   * implementation that also cleared the helper-owned string pointers would
   * survive the second call. A surviving crash is a genuine non-idempotence
   * bug in the region. */
  dwg_free (&dwg);
  dwg_free (&dwg); /* second teardown: probes helper non-idempotence */

  free (buf);
  return 0;
}