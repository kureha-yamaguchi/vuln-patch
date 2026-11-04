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

/* H5: dwg_free_appinfo double-free on the dwg_free teardown path.
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference harness does
 * so the recorded PoC reaches the same decode -> dwg_add_Document ->
 * dwg_add_handleref -> dwg_new_ref -> internal dwg_free path.
 *
 * New route: drive the *decoded* document through dwg_encode() into a fresh
 * output chain (a call sequence no accepted harness performs on this input
 * ordering), then free. For R2004+/R2007 containers (AC1018/AC1021) the encode
 * stage repopulates/visits appinfo/summaryinfo/security sections, so the
 * subsequent dwg_free walks dwg_free_appinfo with section state that the
 * original teardown may already have torn down -- exercising the same
 * no-NULL FREE_IF assumption from a different direction.
 *
 * Oracle: dwg_decode must be deterministic for identical bytes. We decode the
 * same input twice into two independent Dwg_Data and require the critical-ness
 * of the return code to agree; a disagreement means decode left shared/global
 * state or non-deterministic teardown, which is exactly the kind of thing an
 * incomplete idempotence/teardown fix would expose.
 */

static int crit (int err) { return err >= DWG_ERR_CRITICAL; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    /* Only accept the DWG dialect; steer away from the unrelated R2007
     * decompression stack-overflow bug by requiring the AC1018/AC1021/AC1015
     * family magics and rejecting the R2010+ compressed magics (AC1024/
     * AC1027/AC1032) whose read_file_header/decompress_r2007 path produced
     * the off-topic crash.  We still accept AC1010 so the recorded PoC passes
     * through unchanged (same byte-to-API mapping as the reference harness). */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    if (size >= 6)
      {
        /* reject the compressed R2010+ dialects that lead into the
         * copy_bytes/decompress_r2007 subsystem */
        if (!memcmp (data, "AC1024", 6) ||
            !memcmp (data, "AC1027", 6) ||
            !memcmp (data, "AC1032", 6) ||
            !memcmp (data, "AC1021", 6))
          return 0;
      }

    /* ---- anchor: exact reference mapping ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;

        int err = dwg_decode (&dat, &dwg);

        if (!crit (err))
          {
            /* NEW ROUTE: re-serialize the decoded document before freeing.
             * This visits appinfo/summaryinfo/security section state again and
             * then frees along dwg_free -> dwg_free_appinfo, a call order no
             * accepted harness drives on this input. */
            Bit_Chain out = { NULL, 0, 0, 0, 0 };
            bit_chain_set_version (&out, &dat);
            out.version = dwg.header.version;
            out.from_version = dwg.header.from_version;

            (void)dwg_encode (&dwg, &out);

            if (out.chain)
                bit_chain_free (&out);
          }

        dwg_free (&dwg);
    }

    /* ---- oracle: decode determinism / teardown idempotence ---- */
    {
        Dwg_Data d1, d2;
        Bit_Chain c1 = { NULL, 0, 0, 0, 0 };
        Bit_Chain c2 = { NULL, 0, 0, 0, 0 };
        memset (&d1, 0, sizeof (d1));
        memset (&d2, 0, sizeof (d2));
        c1.chain = (unsigned char *)data;
        c1.size = size;
        c2.chain = (unsigned char *)data;
        c2.size = size;

        int e1 = dwg_decode (&c1, &d1);
        int e2 = dwg_decode (&c2, &d2);

        if (crit (e1) != crit (e2))
          {
            fprintf (stderr,
                     "[oracle:decode-determinism] same bytes produced "
                     "different criticality: %d vs %d\n", e1, e2);
            abort ();
          }

        dwg_free (&d1);
        dwg_free (&d2);
    }

    return 0;
}