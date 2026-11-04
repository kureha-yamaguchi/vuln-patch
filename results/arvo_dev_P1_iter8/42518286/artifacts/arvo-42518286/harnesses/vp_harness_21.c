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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Anchor: keep the reference harness's byte-to-API mapping for the DWG
     path exactly.  The recorded PoC starts with 'AC1010' -> dwg_decode on a
     Bit_Chain built directly over (data,size), no re-encoding, no prefix. */
  if (size <= 2)
    return 0;

  /* Only drive the DWG decode path (the PoC dialect: AC10..).  Explicitly
     steer AWAY from the DXF header parser (which calls exit()) and from the
     JSON path, so crashes come from the preR13 decode / dwg_free teardown
     region this set targets, not an unrelated importer stage. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    int err;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *) data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        /* Mirror the reference harness cleanup: dwg_decode's own error path
           may already have torn the document down internally (the H8/A root
           cause).  dwg_free must be idempotent and safe here. */
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE / divergence #1:
       Re-encode the freshly decoded document before tearing it down.  This
       drives the same decoded state through dwg_encode's output stage, which
       walks header_vars, section and object_ref structures the generic
       target does not exercise on this decode path, and can expose a
       teardown that leaves dangling or double-owned pointers. */
    {
      Bit_Chain out = { NULL, 0, 0, 0, 0 };
      bit_chain_set_version (&out, &dat);
      out.version = dwg.header.version;
      out.from_version = dwg.header.from_version;
      (void) dwg_encode (&dwg, &out);
      if (out.chain)
        bit_chain_free (&out);
    }

    /* NEW ROUTE / divergence #2 + ORACLE:
       The root cause is that dwg_free is NOT idempotent: the helpers
       (dwg_free_preR13_header_vars, dwg_free_header_vars, dwg_free_summaryinfo,
       dwg_free_appinfo, dwg_free_security, dwg_free_acds, ...) free pointers
       without NULLing them, while dwg_free's tail zeroes the counters.  A
       correct teardown must leave the document in a state where a *second*
       dwg_free is a no-op.  We assert that explicitly: after the first
       dwg_free, num_objects / num_object_refs / num_classes must be 0 and the
       owned array pointers must have been reset to NULL.  If they were freed
       but not cleared, a second dwg_free would double-free them -- which is
       exactly the family of bugs this set probes. */
    dwg_free (&dwg);

    if (dwg.num_objects != 0 || dwg.num_object_refs != 0
        || dwg.num_classes != 0)
      {
        fprintf (stderr,
                 "[oracle:free-not-idempotent] counters not reset after "
                 "dwg_free: num_objects=%u num_object_refs=%u num_classes=%u\n",
                 (unsigned) dwg.num_objects,
                 (unsigned) dwg.num_object_refs,
                 (unsigned) dwg.num_classes);
        abort ();
      }

    if (dwg.object != NULL || dwg.object_ref != NULL || dwg.dwg_class != NULL
        || dwg.object_map != NULL)
      {
        fprintf (stderr,
                 "[oracle:free-dangling-owner] owning array not NULLed after "
                 "dwg_free: object=%p object_ref=%p dwg_class=%p object_map=%p\n",
                 (void *) dwg.object, (void *) dwg.object_ref,
                 (void *) dwg.dwg_class, (void *) dwg.object_map);
        abort ();
      }

    /* Divergence #3:
       Since dwg_free's contract (per the counters/arrays above) is that a
       freed document is clean, a second dwg_free MUST be safe.  Drive it:
       on the vulnerable build where helpers (e.g. dwg_free_preR13_header_vars,
       dwg_free_header_vars, dwg_free_summaryinfo, dwg_free_appinfo,
       dwg_free_security, dwg_free_acds) left string/handle pointers dangling,
       this second call double-frees them -- the root-cause defect, reached
       here on a clean re-driven path rather than via the internal error path. */
    dwg_free (&dwg);
  }

  return 0;
}