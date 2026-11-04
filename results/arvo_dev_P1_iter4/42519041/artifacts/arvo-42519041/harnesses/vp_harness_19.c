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

/* H5: bit_read_RS straddling the section/header-vars boundary on the
 * R13-R2000 decode path.  We scaffold a valid 'AC1015' container and splice
 * fuzz bytes into the section-locator table and overall length, so the CRC
 * RS read (bit_read_RS, built from bit_read_B) and the subsequent
 * header-variables bit reads run against a buffer that can end mid-read.
 *
 * NEW ROUTE: in addition to dwg_decode we exercise dwg_bmp on the decoded
 * state (a public entry not driven on this path by earlier harnesses) and
 * add an oracle on the final bit-chain position.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough bytes to shape the header + a section table. */
    if (size < 64)
        return 0;

    /* We build our own container; the fuzz bytes steer the fields that
     * matter (section count, section addresses/sizes, overall length, and
     * the header-vars bitstream).  Carve a target total length from the
     * first fuzz bytes so libFuzzer owns where the buffer ends. */

    /* Total buffer length: between 64 and 'size'. The truncation point is
     * what makes bit_read_RS / the header-vars reads straddle the end. */
    size_t carved_len = 64u + ((size_t)data[0] | ((size_t)data[1] << 8));
    if (carved_len > size)
        carved_len = size;
    if (carved_len < 64)
        carved_len = 64;

    unsigned char *buf = (unsigned char *)malloc(carved_len);
    if (!buf)
        return 0;
    memset(buf, 0, carved_len);
    /* Payload after our control bytes becomes the bitstream body. */
    memcpy(buf, data, carved_len);

    /* ---- Fixed 'AC1015' magic so dwg_decode takes the R13-R2000 path ---- */
    buf[0] = 'A'; buf[1] = 'C'; buf[2] = '1';
    buf[3] = '0'; buf[4] = '1'; buf[5] = '5';
    buf[6] = 0x00;

    /* The header.spec reads a block starting at 0x06; the section locator
     * records begin at 0x15.  Leave 0x06..0x14 as fuzz-derived bytes but
     * ensure dat->byte lands on 0x15 for the RL numsections read (handled
     * by the library's own positioning via header.spec).
     *
     * numsections is read as an RL at 0x15. Carve it to a legal 3..6 range
     * so decode_R13_R2000 proceeds to build the section table and reach the
     * CRC RS read.  */
    unsigned numsec = 3u + (data[2] % 4u); /* 3..6 */
    buf[0x15] = (unsigned char)(numsec & 0xff);
    buf[0x16] = 0x00;
    buf[0x17] = 0x00;
    buf[0x18] = 0x00;

    /* Section locator records start at 0x19: each is RC number, RL address,
     * RL size = 9 bytes.  The address+size<=dat->size guard must pass for
     * each, else decode bails before the CRC.  We set addresses/sizes that
     * point just inside carved_len so the buffer legitimately ends right
     * where the header-vars / CRC reads continue past.
     *
     * We make section[0] (AcDb:Header) address point near the end of the
     * buffer with a size that exactly reaches the end, so the header-vars
     * bitstream (and the preceding CRC RS) is forced to the boundary. */
    {
        size_t pos = 0x19;
        /* Choose a header-vars section start that leaves only a few bytes. */
        unsigned hv_addr = (unsigned)(carved_len > 32 ? carved_len - 16 : 0);
        unsigned hv_size = (unsigned)(carved_len - hv_addr);

        for (unsigned j = 0; j < numsec && pos + 9 <= carved_len; j++)
        {
            unsigned addr, sz;
            if (j == 0)
            {
                addr = hv_addr;
                sz   = hv_size;
            }
            else
            {
                /* Steer other sections from fuzz bytes but keep them in
                 * bounds so the per-section guard passes. */
                unsigned a = ((unsigned)data[(pos) % size]
                              | ((unsigned)data[(pos + 1) % size] << 8));
                a %= (unsigned)carved_len;
                unsigned s = data[(pos + 2) % size];
                if ((size_t)a + s > carved_len)
                    s = (unsigned)(carved_len - a);
                addr = a;
                sz   = s;
            }

            buf[pos + 0] = (unsigned char)j;                    /* number RC */
            buf[pos + 1] = (unsigned char)(addr & 0xff);        /* addr  RL */
            buf[pos + 2] = (unsigned char)((addr >> 8) & 0xff);
            buf[pos + 3] = (unsigned char)((addr >> 16) & 0xff);
            buf[pos + 4] = (unsigned char)((addr >> 24) & 0xff);
            buf[pos + 5] = (unsigned char)(sz & 0xff);          /* size  RL */
            buf[pos + 6] = (unsigned char)((sz >> 8) & 0xff);
            buf[pos + 7] = (unsigned char)((sz >> 16) & 0xff);
            buf[pos + 8] = (unsigned char)((sz >> 24) & 0xff);
            pos += 9;
        }
        /* Right after the locator table comes the 2-byte CRC (bit_read_RS).
         * By letting carved_len be small we can position so that this RS,
         * or the first header-vars bit reads, land at the boundary. */
    }

    /* ---- Drive the real decoder: this reaches decode_R13_R2000 ->
     * bit_read_RS (CRC) and dwg_decode_header_variables -> bit_read_B ---- */
    Dwg_Data dwg;
    Bit_Chain dat;
    memset(&dwg, 0, sizeof(dwg));
    memset(&dat, 0, sizeof(dat));
    dat.chain = buf;
    dat.size  = carved_len;
    dat.byte  = 0;
    dat.bit   = 0;

    int err = dwg_decode(&dat, &dwg);

    /* Oracle: after a successful-enough decode, the read cursor must never
     * have been advanced past the buffer end.  Any correct reader keeps
     * dat->byte <= dat->size; if the missing per-read bounds check let a
     * read run off the end but ASan did not catch the particular byte
     * (e.g. masked by the NUL copy or allocator slack), this still flags a
     * sibling of the root cause. */
    if (dat.chain == buf && dat.byte > dat.size)
    {
        fprintf(stderr,
                "[oracle:cursor_past_end] dat.byte=%lu > dat.size=%lu\n",
                (unsigned long)dat.byte, (unsigned long)dat.size);
        abort();
    }

    if (err < DWG_ERR_CRITICAL)
    {
        /* NEW ROUTE: pull the thumbnail BMP out of the decoded state.
         * dwg_bmp walks dwg->thumbnail which was populated (or left zero)
         * by the same decode path; drive it to exercise a public entry no
         * accepted harness uses on this R13-R2000 route. */
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp(&dwg, &bmpsize);
        (void)bmp;
        (void)bmpsize;
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}