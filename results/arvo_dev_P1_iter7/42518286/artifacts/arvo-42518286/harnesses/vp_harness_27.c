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
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

/* Route: decode an in-memory pre-R13 (AC1010) stream, then drive the
 * thumbnail/BMP extraction path (dwg_bmp) which reads dwg->thumbnail /
 * object_ref state, BEFORE the anchored dwg_free.  Add an aliasing
 * oracle that directly tests the root-cause assumption: a handleref
 * must be owned by exactly one container.  If two distinct slots in the
 * global object_ref[] table hold the SAME pointer, the single-ownership
 * invariant dwg_free relies on is already broken and dwg_free will
 * double-free it -- we report that as an oracle violation rather than
 * waiting for the sanitizer's generic double-free symptom. */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (!g_inited)
      {
        g_inited = 1;
      }

    /* Need the magic the reference harness keys on. */
    if (size < 6)
      return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
      return 0;

    /* Build the variant container in-harness: force the pre-R13 AC1010
     * dialect so the fuzzer starts inside the right branch of dwg_free
     * (dwg->header.version < R_13 -> dwg_free_preR13_header_vars).
     * Splice the fuzz bytes after the 6-byte magic untouched so the
     * handle-value fields (the 0xffffffff regions) stay fuzzer-owned. */
    unsigned char *buf = (unsigned char *) malloc (size + 1);
    if (!buf)
      return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';
    /* fixed magic selecting pre-R13 decode */
    memcpy (buf, "AC1010", 6);

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE #1: drive the thumbnail/BMP extraction over the decoded
     * state.  dwg_bmp walks dwg->thumbnail (and depends on the same
     * header/version machinery) -- a public entry no accepted harness
     * drives between decode and free on this path. */
    {
      BITCODE_RL bmpsize = 0;
      /* dwg_bmp is a public API; it returns the bmp pointer and fills
       * the size.  We do not free what the library owns. */
      (void) dwg_bmp (&dwg, &bmpsize);
    }

    /* NEW ROUTE #2 (oracle): directly test the single-ownership
     * invariant that dwg_free assumes over the global object_ref table.
     * The root cause is that a handleref allocated by dwg_new_ref and
     * stored in header_vars is ALSO present in object_ref[]; dwg_free
     * then frees it twice.  Any duplicate pointer in object_ref[] is a
     * manifestation of the same aliasing assumption being violated.
     * Catch it here so a fix that merely suppresses the reported symptom
     * (but leaves the aliasing) still fails this harness. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL n = dwg.num_object_refs;
        /* Keep per-input work bounded so the fuzzer stays fast. */
        BITCODE_BL cap = n;
        if (cap > 4096)
          cap = 4096;
        for (BITCODE_BL i = 0; i < cap; ++i)
          {
            void *pi = (void *) dwg.object_ref[i];
            if (!pi)
              continue;
            for (BITCODE_BL j = i + 1; j < cap; ++j)
              {
                if ((void *) dwg.object_ref[j] == pi)
                  {
                    fprintf (stderr,
                             "[oracle:object_ref-alias] object_ref[%u] and "
                             "object_ref[%u] share the same pointer %p; "
                             "single-ownership invariant violated, dwg_free "
                             "will double-free\n",
                             (unsigned) i, (unsigned) j, pi);
                    fflush (stderr);
                    abort ();
                  }
              }
          }
      }

    /* Anchored call: reach dwg_free along the pre-R13 branch, after the
     * thumbnail route and oracle have done real work. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}