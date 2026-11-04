/*****************************************************************************/
/*  LibreDWG fuzz harness — sibling-bug probe for the preR13 double-free     */
/*  in dwg_free / dwg_free_preR13_header_vars.                               */
/*                                                                           */
/*  Root cause: a handleref duplicated into the preR13 header variables and  */
/*  also tracked in dwg->object_ref is freed twice when dwg_free walks both  */
/*  the header-var free path and the global object_ref array.  The existing  */
/*  harnesses reach this through dwg_decode + dwg_free only.  This harness    */
/*  opens a NEW ROUTE: it re-encodes the decoded dwg (dwg_encode) back into a */
/*  fresh bit-chain and decodes that SECOND image into a SECOND Dwg_Data,     */
/*  then frees BOTH.  The second decode drives the same preR13 header-var /   */
/*  object_ref duplication logic along an encode->decode round-trip path no   */
/*  accepted harness exercises, and the metamorphic guard below checks the    */
/*  round-trip preserved the DWG version — a relation any correct             */
/*  implementation must respect.                                              */
/*****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 3)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping for the anchor:
       a DWG image starts with "AC..".  Only drive the DWG path here. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;  /* no re-encoding, same as reference */
    dat.size = size;

    /* ANCHOR: decode the fuzzed bytes exactly as the reference harness does. */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    /* NEW ROUTE: round-trip encode the just-decoded document, then decode the
       re-encoded image into a SECOND Dwg_Data.  This exercises the preR13
       header-var / object_ref duplication along an encode->decode path that
       the plain decode+free harnesses never reach. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        BITCODE_RL version_before = dwg.header.version;

        bit_chain_set_version (&out_dat, &dat);
        /* ensure the encoder writes into our own buffer */
        out_dat.version = dwg.header.version;
        out_dat.from_version = dwg.header.from_version;

        if (dwg_encode (&dwg, &out_dat) < DWG_ERR_CRITICAL
            && out_dat.chain != NULL && out_dat.size > 2)
          {
            Dwg_Data dwg2;
            Bit_Chain in2 = { NULL, 0, 0, 0, 0 };

            memset (&dwg2, 0, sizeof (dwg2));
            in2.chain = out_dat.chain;
            in2.size = out_dat.size;

            if (in2.chain[0] == 'A' && in2.chain[1] == 'C')
              {
                int err2 = dwg_decode (&in2, &dwg2);
                if (err2 < DWG_ERR_CRITICAL)
                  {
                    /* Metamorphic oracle: a lossless DWG round-trip must
                       preserve the file version.  Any mismatch is a real bug
                       in the encode/decode pair, not a sanitizer artefact. */
                    if (dwg2.header.version != version_before)
                      {
                        fprintf (stderr,
                                 "[oracle:dwg-roundtrip-version] "
                                 "version changed across encode/decode: "
                                 "%d -> %d\n",
                                 (int)version_before,
                                 (int)dwg2.header.version);
                        abort ();
                      }
                  }
                /* free the second document — drives dwg_free again, now over
                   a freshly re-decoded preR13 header-var / object_ref set. */
                dwg_free (&dwg2);
              }
          }

        if (out_dat.chain)
          bit_chain_free (&out_dat);
    }

    /* free the original decoded document — the anchored crash path. */
    dwg_free (&dwg);
    return 0;
}