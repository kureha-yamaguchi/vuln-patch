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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* Probe the root cause: duplicate handle references created during preR13
 * decode (dwg_add_Document -> dwg_add_handleref -> dwg_new_ref) that
 * dwg_free / dwg_free_preR13_header_vars then double-frees.
 *
 * Keep the reference harness's bytes-to-API mapping: pass (data, size)
 * straight into a Bit_Chain and dwg_decode(), then drive into dwg_free()
 * along the preR13 path. Then explore: a second independent decode/free
 * cycle on the same bytes, to exercise re-entrant allocation/free of the
 * handle-ref tables.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The PoC starts with "AC10..", the DWG magic path in the reference
     * harness. Require the same minimal prefix so mutations that keep it
     * stay on the DWG decode path (matching dat.chain[0]=='A' && [1]=='C'). */
    if (size < 3)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* --- Cycle 1: the anchored path. Decode exactly like the reference
     * harness (no re-encoding, no length prefix), then free. This is the
     * direct route from the fuzz entrypoint through the patched region. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size  = size;

        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* Successful (or partial-but-usable) decode: exercise the free
             * path, which reaches dwg_free_preR13_header_vars for preR13
             * files and frees the handle-ref tables created during
             * dwg_add_Document. This is the crash-frame region. */
            dwg_free (&dwg);
          }
        else
          {
            /* Even on critical error the reference harness frees. */
            dwg_free (&dwg);
          }
    }

    /* --- Cycle 2: re-entrant exploration. Run a second fully independent
     * decode/free on the SAME bytes. If a handle-ref or header-var pointer
     * is aliased/shared and freed more than once, this doubles the pressure
     * on the same allocation/free bookkeeping the root cause lives in, and
     * exposes sibling double-frees reachable through repeated use. Use a
     * private NUL-terminated copy to avoid any aliasing with the first
     * chain and to satisfy string-sensitive parsers. */
    {
        unsigned char *copy = (unsigned char *)malloc (size + 1);
        if (copy)
          {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };

            memcpy (copy, data, size);
            copy[size] = '\0';

            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = copy;
            dat2.size  = size;

            (void)dwg_decode (&dat2, &dwg2);
            dwg_free (&dwg2);

            free (copy);
          }
    }

    return 0;
}