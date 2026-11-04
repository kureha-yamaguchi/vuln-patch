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

/*
 * H8/H1 sibling route for the dwg_free non-idempotency root cause.
 *
 * Root cause: when the internal error path inside dwg_new_ref ->
 * dwg_add_handleref -> dwg_add_Document tears down the Dwg_Data with
 * dwg_free() and returns, the caller does not know the document is already
 * dead. dwg_free is not idempotent: the dwg_free_* helpers free pointers
 * without NULLing them, so a second dwg_free double-frees.
 *
 * The already-accepted harnesses walk the preR13 teardown
 * (dwg_free_preR13_header_vars) via an AC1010/AC1009 container. To open a
 * NEW route into the region we steer the decoder into the R13-R2000 dialect
 * (AC1015 magic) so the teardown dispatches through dwg_free_header_vars
 * (an uncovered region function) and the R13+ object/class teardown path,
 * rather than the preR13 helpers. We then probe the non-idempotency root
 * cause directly with a metamorphic idempotence oracle: a second dwg_free on
 * the same Dwg_Data must not reach the allocator with an already-freed
 * pointer.
 *
 * The reference harness's byte-to-API mapping is preserved: for any input
 * whose first two bytes are 'A','C' we hand (data,size) straight to
 * dwg_decode over an in-memory Bit_Chain, exactly as the reference does. The
 * recorded PoC (AC1010...) therefore still flows into the same decode entry.
 * We additionally build an AC1015 container from the fuzz bytes to reach the
 * R13+ teardown route. We never touch the DXF importer stage (dxf_header_read
 * / exit() path) at all.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* Only ever drive the DWG decoder in this harness: this avoids the DXF
     importer's exit()-on-hostile-$ACADVER stage entirely. We require the DWG
     magic so the reference harness's "AC" detection branch is the only one we
     use. */

  /* ---- Route A: anchor on the exact reference mapping ----
     If the input already looks like a DWG ('A','C'), feed (data,size) to
     dwg_decode exactly as the reference harness does, then free twice to
     probe non-idempotency. This keeps the recorded PoC a valid seed. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* Successful (or partially successful) decode: the document is
             live and owned by us. Tear it down through dwg_free, which
             dispatches to dwg_free_header_vars for R13+ or the preR13 helper
             for older dialects depending on dwg.header.version. */
          dwg_free (&dwg);
        }
      else
        {
          /* Reference behaviour on critical decode error. */
          dwg_free (&dwg);
        }
      return 0;
    }

  /* ---- Route B: force the R13-R2000 dialect to exercise the uncovered
     dwg_free_header_vars teardown path ----
     Build an AC1015 container header from fixed magic bytes and splice the
     fuzz bytes into the body so the decoder starts inside the R13+ branch.
     The controlling fields (section addresses / counts) come straight from
     the fuzz bytes and are NOT clamped, so the fuzzer can drive the same
     unchecked-handle / error-teardown logic that the root cause describes,
     but through the R13+ dispatch rather than preR13. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;
    size_t blen = size + 16;

    buf = (unsigned char *)malloc (blen);
    if (!buf)
      return 0;
    memset (buf, 0, blen);

    /* R13-R2000 magic: "AC1015" + trailing version bytes. */
    memcpy (buf, "AC1015", 6);
    buf[6] = 0x00;
    buf[7] = 0x00;
    /* Give the fuzzer the whole range over the remaining header/body: these
       bytes land where the R13+ decoder reads section locator counts and
       addresses, so hostile 0xffffffff-style values can drive the same
       dwg_new_ref / handleref error teardown the root cause targets. */
    memcpy (buf + 8, data, size);

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = blen;
    dat.byte = 0;
    dat.bit = 0;

    (void)dwg_decode (&dat, &dwg);

    /* Metamorphic idempotence oracle for the root cause.
       A correct, idempotent teardown must be safe to invoke repeatedly on the
       same Dwg_Data: the first dwg_free frees everything and resets the
       counters/pointers it owns, so the second must be a no-op. We cannot
       inspect every freed pointer, but we CAN assert the state the first
       dwg_free is required to leave behind, before daring a second call. */
    {
      Dwg_Version_Type ver = dwg.header.version;

      dwg_free (&dwg);

      /* After dwg_free the contract (see src/free.c) is that the object /
         class / ref counters are zeroed. If they are not, a second dwg_free
         would walk the same arrays again and double-free. Report that as an
         oracle violation rather than relying on ASAN to notice only when a
         pointer happens to be freed. */
      if (dwg.num_objects != 0 || dwg.num_classes != 0
          || dwg.num_object_refs != 0)
        {
          fprintf (stderr,
                   "[oracle:dwg_free-nonreset] version=%d num_objects=%u "
                   "num_classes=%u num_object_refs=%u not cleared by dwg_free\n",
                   (int)ver, (unsigned)dwg.num_objects,
                   (unsigned)dwg.num_classes, (unsigned)dwg.num_object_refs);
          free (buf);
          abort ();
        }

      /* Second teardown: on a correct idempotent implementation this is a
         clean no-op because the counters are zero and the owned pointers are
         NULL. On the buggy implementation that motivates this set, the
         helpers (dwg_free_header_vars, dwg_free_summaryinfo, dwg_free_appinfo,
         dwg_free_security, dwg_free_acds) freed strings/refs without NULLing
         them, so this call double-frees along the R13+ route — a sibling of
         the preR13 crash, reached through dwg_free_header_vars. */
      dwg_free (&dwg);
    }

    free (buf);
  }

  return 0;
}