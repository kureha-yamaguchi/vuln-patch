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
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

/*
 * H4: dwg_free_summaryinfo double-free route.
 *
 * Route novelty vs. accepted set (which only calls dwg_decode/dwg_encode/dwg_free):
 *  - After decoding, we drive the SAME decoded Dwg_Data through a public
 *    OUTPUT converter (dwg_write_dxf / dwg_write_json) that walks the
 *    summaryinfo / object_ref / section structures. This exercises the
 *    region via a different public entry point and a different call order
 *    before the anchored dwg_free, so on a fixed build the fuzzer continues
 *    exploring the SummaryInfo teardown path.
 *
 * Byte-to-API mapping for the recorded PoC is preserved: if the input begins
 * with 'A''C' we pass (data,size) straight to dwg_decode exactly like the
 * reference harness, so the seed still reaches the anchored path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    int is_dwg;

    if (size < 3)
        return 0;

    memset (&dwg, 0, sizeof (dwg));

    /* Keep the reference harness mapping EXACTLY for the DWG case so the
       recorded PoC (AC1010...) still flows into the anchored call. */
    dat.chain = (unsigned char *)data;
    dat.size  = size;

    is_dwg = (data[0] == 'A' && data[1] == 'C');

    if (is_dwg)
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            /* internal error paths (incl. dwg_new_ref failure that calls the
               internal dwg_free) may already have torn down the doc; the
               reference harness still calls dwg_free here. This is the anchor. */
            dwg_free (&dwg);
            return 0;
          }
      }
    else
      {
        /* non-DWG: nothing to decode via dwg_decode; bail, we only
           explore the DWG summaryinfo teardown route here. */
        return 0;
      }

    /* NEW ROUTE: before the final dwg_free, push the decoded document through
       a public output converter. These walk header_vars, summaryinfo,
       object_ref and section structures -- the same memory the H4 hypothesis
       says is double-freed -- via an entry point no accepted harness uses.
       Any use-after-free / double-free introduced on the internal error path
       will surface here or in the subsequent dwg_free with a NEW stack. */

    memset (&out_dat, 0, sizeof (out_dat));
    bit_chain_set_version (&out_dat, &dat);

#ifndef DISABLE_DXF
    {
        /* Drive the summaryinfo / section-bearing document through the DXF
           writer. We let the library allocate out_dat.chain and free it. */
        Bit_Chain odx;
        memset (&odx, 0, sizeof (odx));
        bit_chain_set_version (&odx, &dat);
        odx.version = dwg.header.version;
        if (dwg_write_dxf (&odx, &dwg) < DWG_ERR_CRITICAL)
          {
            if (odx.chain)
              bit_chain_free (&odx);
          }
        else if (odx.chain)
          {
            bit_chain_free (&odx);
          }
    }
#endif

#if !defined(DISABLE_DXF) && !defined(DISABLE_JSON)
    {
        /* And the JSON writer, which emits summaryinfo props / strings
           explicitly -- another independent walk of the same structures. */
        Bit_Chain oj;
        memset (&oj, 0, sizeof (oj));
        bit_chain_set_version (&oj, &dat);
        oj.version = dwg.header.version;
        if (dwg_write_json (&oj, &dwg) < DWG_ERR_CRITICAL)
          {
            if (oj.chain)
              bit_chain_free (&oj);
          }
        else if (oj.chain)
          {
            bit_chain_free (&oj);
          }
    }
#endif

    /* Re-encode as well: dwg_encode re-reads summaryinfo/section pointers,
       giving a third independent traversal of the H4 memory before free. */
    {
        Bit_Chain enc;
        memset (&enc, 0, sizeof (enc));
        bit_chain_set_version (&enc, &dat);
        enc.version = dwg.header.version;
        if (dwg_encode (&dwg, &enc) < DWG_ERR_CRITICAL)
          {
            if (enc.chain)
              bit_chain_free (&enc);
          }
        else if (enc.chain)
          {
            bit_chain_free (&enc);
          }
    }

    if (out_dat.chain)
      bit_chain_free (&out_dat);

    /* Anchored teardown: the external dwg_free. If an internal error path
       already freed summaryinfo/header_vars/section pointers without NULLing
       them (the H4 root cause), this second free double-frees. */
    dwg_free (&dwg);

    return 0;
}