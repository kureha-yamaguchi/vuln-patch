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

/* R2004 scaffold: an AC1018 container header, so dwg_decode takes the
 * VERSION(R_2004) -> decode_R2004 -> read_2004_section_header ->
 * dwg_decode_header_variables path (sibling H4). The fuzzer owns the
 * body bytes (section/page map, declared sizes, compressed data). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 64)
        return 0;

    /* ---- Build the R2004 container in the harness. ----
     * We splice the fuzz bytes into the file body but force the magic
     * so the library starts in the R2004 dialect instead of discovering
     * it. The first 6 bytes select the version branch. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[total] = '\0';

    /* Force AC1018 magic (R_2004) at the front so dwg_decode dispatches
     * to decode_R2004 -> read_2004_section_header. The fuzzer still owns
     * every subsequent field (page/section map addresses, declared
     * decompressed sizes, compressed payload) so that
     * read_2004_section_header can hand an undersized chain into the
     * header-variable bit readers. */
    memcpy(buf, "AC1018", 6);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);

    /* ---- NEW ROUTE: exercise bit_read_CRC directly on the decoded
     * chain, a bit-reader region function no accepted harness calls.
     * This is a distinct caller of the same unchecked cursor logic:
     * bit_read_CRC advances through chain[byte] without a strict
     * end-of-buffer guard, mirroring the header-variable over-read.
     * Only run it when decode did not take ownership-destroying paths. */
    if (err < DWG_ERR_CRITICAL && dat.chain == buf && dat.size >= 4)
      {
        /* Carve a start position from the fuzz bytes and point the
         * cursor at (or past) the chain tail, so bit_read_CRC/
         * bit_check_CRC land on the byte==size boundary. */
        unsigned long start = ((unsigned long)buf[8] << 8) | buf[9];
        if (start > dat.size)
            start = dat.size;

        /* bit_read_CRC reads a 16-bit CRC at the current cursor.
         * Position the cursor near EOF, give the fuzzer the whole
         * range of start offsets (do not clamp into a safe interior). */
        dat.byte = start;
        dat.bit = buf[10] & 7;              /* straddle last byte */
        if (dat.byte <= dat.size)
          {
            uint16_t c1 = bit_read_CRC(&dat);

            /* Oracle: a re-read of the CRC from the same fixed start
             * must yield the same value for any correct reader; the
             * cursor advance must be deterministic. */
            dat.byte = start;
            dat.bit = buf[10] & 7;
            unsigned long bpos_before = bit_position(&dat);
            uint16_t c2 = bit_read_CRC(&dat);
            unsigned long bpos_after = bit_position(&dat);

            if (c1 != c2)
              {
                fprintf(stderr,
                        "[oracle:crc_nondeterministic] %04X != %04X\n",
                        c1, c2);
                abort();
              }
            /* CRC is 16 bits: a correct reader advances exactly 16. */
            if (bpos_after - bpos_before != 16 && dat.byte + 2 <= dat.size)
              {
                fprintf(stderr,
                        "[oracle:crc_advance] advanced %lu bits, expected 16\n",
                        bpos_after - bpos_before);
                abort();
              }
          }

        /* Second new route: bit_check_CRC over a fuzzer-chosen window.
         * It walks chain[start..byte] via bit_calc_CRC then reads a
         * trailing RS; a start beyond a short section reproduces the
         * same boundary over-read along a caller the set hasn't used. */
        unsigned long cstart = ((unsigned long)buf[11] << 8) | buf[12];
        if (cstart <= dat.size)
          {
            dat.byte = cstart;
            dat.bit = 0;
            (void)bit_check_CRC(&dat, cstart, 0xC0C1);
          }
      }

    dwg_free(&dwg);
    free(buf);
    return 0;
}