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

/* Drive the same DWG header-variables decode path (the crash region in
 * dwg_decode_header_variables -> bit_read_B), but open a new route:
 *  - after dwg_decode, exercise public APIs not covered by earlier harnesses
 *    (dwg_resolve_handle, dwg_add_object, dwg_bmp),
 *  - then re-run dwg_decode on a *truncated* copy of the same bytes so the
 *    fuzzer stresses the same bit_read_B overflow site at different dat->size
 *    boundaries (sibling: same root cause, different section-size trust).
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)
        return 0;
    /* keep the reference harness bytes-to-API mapping: raw (data,size) as the
     * DWG chain, no re-encoding, no length prefix. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* ---- Anchor: primary decode, exactly as the reference harness ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;

        int err = dwg_decode (&dat, &dwg);

        /* Oracle: after a non-critical decode the read cursor must never have
         * been left past the end of the input chain. bit_read_B and friends
         * advance dat->byte; if the overflow guard is incomplete the cursor
         * can end up beyond dat->size even when the symptom (the OOB read)
         * was masked. Any correct decoder keeps byte <= size. */
        if (err < DWG_ERR_CRITICAL)
        {
            if (dat.byte > dat.size)
            {
                fprintf (stderr,
                         "[oracle:cursor-overrun] dat.byte=%lu > dat.size=%lu\n",
                         (unsigned long)dat.byte, (unsigned long)dat.size);
                abort ();
            }

            /* ---- New route: drive decoded state through uncovered public APIs. */
            {
                BITCODE_RL bmpsize = 0;
                (void)dwg_bmp (&dwg, &bmpsize);

                /* Resolve a handful of handles derived from the fuzz input;
                 * dwg_resolve_handle walks dwg->object_map / object_ref which
                 * were populated from the same bit-level reads. */
                for (unsigned i = 0; i < 8 && (size_t)(i + 1) < size; i++)
                {
                    unsigned long absref =
                        ((unsigned long)data[size - 1 - i] << 8) | data[i];
                    (void)dwg_resolve_handle (&dwg, absref);
                }

                /* Grow the object vector via the public add path; this touches
                 * dwg_add_object, a region function no accepted harness calls. */
                (void)dwg_add_object (&dwg);
            }
        }
        dwg_free (&dwg);
    }

    /* ---- Explore: re-decode a truncated view of the same bytes. ----
     * The header-variables section trusts section address/size against
     * dat->size; shrinking dat->size moves those boundaries and re-exercises
     * the bit_read_B overflow site from a different sizing, which is exactly
     * the sibling-input dimension of the original bug. */
    {
        size_t cut = ((size_t)data[7] * 131u + (size_t)data[8]) % size;
        if (cut >= 58 && cut < size)
        {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            unsigned char *copy = (unsigned char *)malloc (cut);
            if (copy)
            {
                memcpy (copy, data, cut);
                memset (&dwg2, 0, sizeof (dwg2));
                dat2.chain = copy;
                dat2.size = cut;

                int err2 = dwg_decode (&dat2, &dwg2);
                if (err2 < DWG_ERR_CRITICAL && dat2.byte > dat2.size)
                {
                    fprintf (stderr,
                             "[oracle:cursor-overrun-trunc] "
                             "dat.byte=%lu > dat.size=%lu\n",
                             (unsigned long)dat2.byte,
                             (unsigned long)dat2.size);
                    abort ();
                }
                dwg_free (&dwg2);
                free (copy);
            }
        }
    }

    return 0;
}