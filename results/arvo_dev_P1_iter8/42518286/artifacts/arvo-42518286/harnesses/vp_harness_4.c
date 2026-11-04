/*****************************************************************************/
/*  LibreDWG H4 variant harness: dwg_free_summaryinfo double-free probe       */
/*****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * ROOT CAUSE (H4): dwg_free is not idempotent. The internal error path in
 * dwg_new_ref (dwg_add_handleref -> dwg_add_Document) may tear down the whole
 * Dwg_Data via dwg_free() and return NULL, leaving the caller with a document
 * that still looks live. When the caller then calls dwg_free() again, every
 * non-NULLed helper double-frees. For R2004+ (AC1018) files that parsed a
 * SummaryInfo section, dwg_free_summaryinfo frees summaryinfo TU strings and
 * props without clearing them; a second dwg_free re-frees those.
 *
 * ROUTE (new): drive an R2004-dialect DWG (AC1018 magic) through dwg_decode so
 * the decoder populates dwg->summaryinfo / section info, then deliberately
 * invoke dwg_free() TWICE on the same Dwg_Data. The reference harness only ever
 * frees once; this exercises the non-idempotent teardown path (dwg_free ->
 * dwg_free_summaryinfo and the unconditional dwg_free_* helpers) that the fix
 * must harden. We also add an oracle: after the first dwg_free, the library
 * should have reset the document's live counters; if a second structural
 * teardown observes stale, non-zero counts that still point at freed memory,
 * that is the idempotency violation.
 *
 * ANCHOR: we keep the reference mapping (data,size) -> Bit_Chain -> dwg_decode
 * for 'AC' prefixed input, so the recorded PoC remains a valid seed. We splice
 * an AC1018 magic into the front of the carved buffer to steer the R2004 path
 * while leaving the rest of the bytes (header/section fields) fully fuzzable.
 */

/* R2004 version magic. The decoder dispatches on this 6-byte magic. */
static const char AC1018_MAGIC[6] = { 'A', 'C', '1', '0', '1', '8' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 8)
    return 0;

  /* Build the variant container in the harness: force the AC1018 (R2004)
     dialect magic, then let the fuzzer own everything after it (the encrypted
     R2004 file header, section map, section info listing AcDb:SummaryInfo, and
     the object map). We do not clamp any of these controlling fields. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Splice the R2004 magic over the first 6 bytes so dwg_decode takes the
     R2004 path (summaryinfo, appinfo, security, acds sections live here).
     Bytes 6.. remain whatever the fuzzer produced — header fields, section
     addresses/counts, the handle values that can make a later add_handleref
     fail just like the PoC's 0xffffffff fields. */
  memcpy (buf, AC1018_MAGIC, sizeof (AC1018_MAGIC));

  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Reference harness frees once here and returns. We instead exercise the
         non-idempotent teardown: free, then free again on the same struct. On
         a correct (idempotent) implementation the second free is a no-op; on
         the vulnerable one it double-frees summaryinfo / header-var strings. */
      dwg_free (&dwg);

      /* Oracle: a correct dwg_free must leave the document in a state where a
         repeated teardown has nothing live to walk. If the live counters are
         still non-zero after the first free, the arrays they index were not
         invalidated and a second free will touch freed memory. */
      if (dwg.num_objects != 0 || dwg.num_object_refs != 0
          || dwg.num_classes != 0)
        {
          fprintf (stderr,
                   "[oracle:dwg_free-not-idempotent] "
                   "stale counters after free: num_objects=%u "
                   "num_object_refs=%u num_classes=%u\n",
                   (unsigned) dwg.num_objects,
                   (unsigned) dwg.num_object_refs,
                   (unsigned) dwg.num_classes);
          abort ();
        }

      /* Second teardown: this is the H4 double-free route (dwg_free ->
         dwg_free_summaryinfo / dwg_free_appinfo / dwg_free_security /
         dwg_free_acds on an R2004 doc already torn down once). */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Decode succeeded (or non-critical). Still drive the double teardown: this
     is the path where an internal error-path dwg_free + external dwg_free
     collide on the same R2004 summaryinfo pointers. */
  dwg_free (&dwg);

  if (dwg.num_objects != 0 || dwg.num_object_refs != 0
      || dwg.num_classes != 0)
    {
      fprintf (stderr,
               "[oracle:dwg_free-not-idempotent] "
               "stale counters after free: num_objects=%u "
               "num_object_refs=%u num_classes=%u\n",
               (unsigned) dwg.num_objects,
               (unsigned) dwg.num_object_refs,
               (unsigned) dwg.num_classes);
      abort ();
    }

  dwg_free (&dwg);

  free (buf);
  return 0;
}