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

/* H8: drive bit_read_3B (a route-in to bit_read_B not yet exercised by this set).
 *
 * Root cause: the bit-level readers assume the cursor is strictly inside the
 * chain before dereferencing dat->chain[dat->byte]. bit_read_3B reads up to
 * three consecutive control bits via repeated bit_read_B; the control-bit loop
 * keeps reading even when the first B lands at byte==size, so the same guard
 * gap over-reads. Here we build a tiny Bit_Chain, position the cursor right at
 * the last byte / last bit (controlled by the fuzzer), and call bit_read_3B.
 *
 * We also drive the same bytes through dwg_decode (the anchored path) so that
 * on the fixed build the whole harness runs and the fuzzer can explore from
 * both routes. The new, distinct route is the direct bit_read_3B call on a
 * cursor the fuzzer steers to the boundary.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* --- Route A (NEW): direct bit_read_3B at a fuzzer-chosen boundary ----- */
    {
        /* Carve a small payload for the bit chain from the tail of the input,
         * and let the fuzzer own the cursor position (byte offset and bit
         * offset) explicitly, without clamping to safe values. */
        uint32_t byte_sel;
        uint8_t  bit_sel;
        size_t   payload_len;
        const uint8_t *payload;

        /* first 4 bytes: raw byte-offset selector (fuzzer controlled) */
        byte_sel = (uint32_t)data[0]
                 | ((uint32_t)data[1] << 8)
                 | ((uint32_t)data[2] << 16)
                 | ((uint32_t)data[3] << 24);
        /* next byte: bit offset selector (fuzzer controlled, 0..7 via mask but
         * we deliberately let 7 through so the straddle case is reachable) */
        bit_sel = data[4] & 0x07;

        /* remaining bytes form the chain payload */
        payload     = data + 5;
        payload_len = size - 5;

        if (payload_len >= 1 && payload_len < (1u << 24))
        {
            /* Own a private copy so nothing the library might touch aliases the
             * libFuzzer-owned buffer. */
            unsigned char *copy = (unsigned char *)malloc(payload_len);
            if (copy)
            {
                Bit_Chain bdat;
                unsigned long before, after;

                memcpy(copy, payload, payload_len);

                memset(&bdat, 0, sizeof(bdat));
                bdat.chain   = copy;
                bdat.size    = payload_len;
                bdat.version = R_2000;
                bdat.from_version = R_2000;

                /* Steer the cursor near / onto the boundary. We fold the raw
                 * selector into [0 .. size] inclusive so the off-by-one
                 * byte==size position is reachable, but bound it so we don't
                 * start absurdly far past the end (the library guard is what we
                 * are testing, not a wild pointer). */
                bdat.byte = (unsigned long)(byte_sel % (payload_len + 1));
                bdat.bit  = bit_sel;

                before = bit_position(&bdat);

                /* The targeted call: three control bits via bit_read_B. */
                (void)bit_read_3B(&bdat);

                after = bit_position(&bdat);

                /* Oracle: a correct bit reader that stops at the boundary must
                 * never advance the logical position beyond the end of the
                 * buffer. If it did, it dereferenced past the chain. This
                 * catches a fix that only suppresses the ASAN symptom but still
                 * lets the cursor run off the end. Guard the case where the
                 * read legitimately did nothing (already at/over end). */
                if (after > (unsigned long)payload_len * 8UL
                    && before <= (unsigned long)payload_len * 8UL)
                {
                    fprintf(stderr,
                            "[oracle:bit_read_3B_overrun] position advanced past "
                            "end: before=%lu after=%lu size_bits=%lu\n",
                            before, after,
                            (unsigned long)payload_len * 8UL);
                    abort();
                }

                free(copy);
            }
        }
    }

    /* --- Route B (anchor): drive the same bytes through the public decode --- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
        Dwg_Data dwg;
        Bit_Chain dat;

        memset(&dwg, 0, sizeof(dwg));
        memset(&dat, 0, sizeof(dat));
        dat.chain = (unsigned char *)data;   /* same mapping as reference */
        dat.size  = size;

        if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
            dwg_free(&dwg);
            return 0;
        }
        dwg_free(&dwg);
    }

    return 0;
}