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

/* dwg_api.h declares the public document-construction API:
   dwg_add_Document and dwg_add_handleref. */
#include "dwg_api.h"

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: keep the reference harness's bytes->API mapping ----
     The PoC begins with 'AC...' and drives dwg_decode on the raw bytes.
     This preserves PoC validity and exercises the preR13 decode path
     that populates object_ref via dwg_new_ref/dwg_add_handleref. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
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
          /* Normal successful-decode cleanup; this is the anchored
             crash path from the PoC. */
          dwg_free (&dwg);
        }
      else
        {
          dwg_free (&dwg);
        }
    }

  /* ---- Diverge: NEW ROUTE into the region via the public
     document-construction API (dwg_add_Document / dwg_add_handleref).
     No accepted harness calls these; they are the H4 allocator path
     (dwg_add_handleref -> dwg_new_ref) that hands out handleref
     pointers also registered in dwg->object_ref.  We force creation of
     multiple handlerefs with fuzzer-controlled handle values, then
     dwg_free, testing whether the returned/duplicate refs are uniquely
     owned. ---- */
  {
    /* Carve a preR13 version selector and a batch of handle values
       from the fuzz bytes.  Give libFuzzer the full value range -- do
       not clamp handle codes/values to "safe" numbers. */
    Dwg_Data *dwg;
    size_t off = 0;
    int imperial;
    unsigned nrefs;
    unsigned i;

    /* need at least one byte for mode + some payload */
    if (size < 2)
      return 0;

    imperial = (data[0] & 1);
    off = 1;

    /* Build a preR13 (R_11) document so free() takes the
       dwg_free_preR13_header_vars branch -- the same dialect as the
       PoC. */
    dwg = dwg_add_Document (R_11, imperial, 0 /* loglevel */);
    if (!dwg)
      return 0;

    /* Each handleref consumes 1 code byte + 4 value bytes from the
       payload. Cap the count so per-input work stays small/fast. */
    nrefs = (size - off) / 5;
    if (nrefs > 64)
      nrefs = 64;

    for (i = 0; i < nrefs; i++)
      {
        const uint8_t *p = data + off + (size_t)i * 5;
        /* Full fuzzer-controlled handle code (incl. values like the
           0xff... seen in the PoC) and absolute ref value. */
        unsigned char code = p[0];
        BITCODE_RLL absref =
            (BITCODE_RLL)p[1] | ((BITCODE_RLL)p[2] << 8)
            | ((BITCODE_RLL)p[3] << 16) | ((BITCODE_RLL)p[4] << 24);

        /* dwg_add_handleref registers a ref in dwg->object_ref and
           returns the pointer; calling it repeatedly (and with
           duplicate values) tests the "uniquely owned" assumption that
           dwg_free relies on. We intentionally DO NOT store or free the
           returned pointer -- the library owns it. */
        (void)dwg_add_handleref (dwg, code, absref, NULL);

        /* Deliberately request the SAME absolute value again to coax a
           duplicate/existing ref back, which is the exact aliasing
           pattern of the root cause. */
        (void)dwg_add_handleref (dwg, code, absref, NULL);
      }

    /* Single teardown: if any returned ref aliased an existing
       object_ref entry and both owners are freed, the double-free
       surfaces here along the public-construction route rather than the
       decode route. */
    dwg_free (dwg);
    free (dwg);
  }

  return 0;
}