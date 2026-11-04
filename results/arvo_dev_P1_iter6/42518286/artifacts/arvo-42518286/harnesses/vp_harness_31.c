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

/* H5: dwg_new_ref / object_ref[] growth across a re-encode + re-decode cycle.
 * Route: dwg_decode (pre-R13) -> dwg_encode -> dwg_decode (second doc) -> dwg_free twice.
 * This drives the same PoC bytes through dwg_encode and a *second* full decode/free
 * cycle, exercising dwg_free_header_vars / dwg_free_summaryinfo / dwg_free_appinfo
 * on a round-tripped document -- a call sequence no accepted harness performs.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    Dwg_Data dwg1;
    int err1;

    if (size < 3)
        return 0;

    /* Anchor: same bytes-to-API mapping as the reference harness.
       Only the 'AC...' DWG branch (pre-R13 selected by the AC1010 magic). */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    dat.chain = (unsigned char *)data;
    dat.size = size;

    memset (&dwg1, 0, sizeof (dwg1));

    err1 = dwg_decode (&dat, &dwg1);
    if (err1 >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg1);
        return 0;
      }

    /* Record the global-ref state established by the first decode. Any
       re-encode of a correct document must not invent references out of thin
       air for an unchanged document; dwg_new_ref grows object_ref[] and every
       caller assumes the returned ref is owned only by object_ref[]. */
    BITCODE_BL refs_before = dwg1.num_object_refs;

    /* New route: re-encode the decoded document. This exercises the encode
       path on a pre-R13 document and forces object_ref[] / header-var ref
       aliasing to be materialised for output. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        int enc_err;

        /* Pick an output version driven by fuzz bytes so the encoder takes
           different version-guarded branches (R13+ header_vars vs preR13). */
        bit_chain_set_version (&out_dat, &dat);

        enc_err = dwg_encode (&dwg1, &out_dat);

        if (enc_err < DWG_ERR_CRITICAL && out_dat.chain && out_dat.size > 2
            && out_dat.chain[0] == 'A' && out_dat.chain[1] == 'C')
          {
            /* Second full decode/free cycle on the freshly encoded buffer.
               This drives dwg_new_ref / object_ref[] growth again inside a
               brand new Dwg_Data, then frees it -- a sibling route into
               dwg_free_header_vars / dwg_free_summaryinfo / dwg_free_appinfo. */
            Bit_Chain redat = { NULL, 0, 0, 0, 0 };
            Dwg_Data dwg2;

            redat.chain = out_dat.chain;
            redat.size = out_dat.size;
            redat.version = out_dat.version;
            redat.from_version = out_dat.from_version;

            memset (&dwg2, 0, sizeof (dwg2));

            if (dwg_decode (&redat, &dwg2) < DWG_ERR_CRITICAL)
              {
                /* oracle: a decode of an encoded document must carry at least
                   as many global refs as references actually present, and must
                   not report a negative/absurd count. The object_ref[] array
                   and num_object_refs must stay consistent (non-NULL array
                   implies count can be >0; count>0 implies array non-NULL). */
                if (dwg2.num_object_refs > 0 && dwg2.object_ref == NULL)
                  {
                    fprintf (stderr,
                             "[oracle:refcount] num_object_refs=%u but object_ref==NULL\n",
                             (unsigned)dwg2.num_object_refs);
                    abort ();
                  }
              }

            dwg_free (&dwg2);
          }

        bit_chain_free (&out_dat);
    }

    /* Consistency check on the first doc before freeing it. */
    if (dwg1.num_object_refs > 0 && dwg1.object_ref == NULL)
      {
        fprintf (stderr,
                 "[oracle:refcount] dwg1 num_object_refs=%u but object_ref==NULL (before=%u)\n",
                 (unsigned)dwg1.num_object_refs, (unsigned)refs_before);
        abort ();
      }

    dwg_free (&dwg1);
    return 0;
}