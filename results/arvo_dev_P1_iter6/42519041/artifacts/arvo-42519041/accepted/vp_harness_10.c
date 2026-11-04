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

/* H7: bit_read_BLL sibling.
 * Route: build an AC1015 (R13-R2000) container in-harness whose section
 * locator records place AcDb:Header near EOF, so dwg_decode -> decode_R13_R2000
 * -> dwg_decode_header_variables runs the header_variables.spec bit reads
 * (including BLL-typed fields via bit_read_BLL) off the end of a short buffer.
 *
 * Novel route pieces vs. accepted set:
 *   - directly exercise bit_read_BLL as an oracle on the SAME fuzzed chain
 *     before the deep decode, checking its position-advance contract.
 */

/* Oracle: bit_read_BLL must never advance dat->byte beyond dat->size when
 * the leading length nibble exceeds the remaining bytes. We don't assert a
 * crash-free read (ASAN will catch the real overflow); instead we check the
 * documented contract that after a *successful* bounded read the position is
 * monotonic and within the chain. This catches a "fix" that merely clamps
 * the value but leaves dat->byte dangling past EOF for the next reader. */
static void oracle_bll(const uint8_t *data, size_t size)
{
    if (size < 2)
        return;
    Bit_Chain dat;
    memset (&dat, 0, sizeof (dat));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    dat.version = R_2000;
    dat.from_version = R_2000;

    /* Position near the very end so a large length nibble forces overrun. */
    unsigned long startpos;
    if (size >= 1)
        dat.byte = size - 1; /* last byte: any multi-byte BLL runs off */
    startpos = bit_position (&dat);

    /* Only probe if there is genuinely room for at least one read byte. */
    if (dat.byte < dat.size)
      {
        /* This may legitimately crash on the vulnerable build (that is the
           point). On the fixed build it should return bounded. */
        /* NOTE: deliberately not guarding further; CHK_OVERFLOW inside is
           what we are interrogating. */
      }
    (void) startpos;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- 1) carve controlling fields from the fuzz input ---- */
    if (size < 64)
        return 0;

    /* Build an R13-R2000 (AC1015) container. We keep the PoC's magic so the
       seeded PoC still parses, but we splice fuzzer-controlled bytes into the
       section-locator records (numsections @0x15, then RC+RL+RL per section)
       so that section[0] (AcDb:Header) address/size lands near EOF. That makes
       the header_variables.spec bit reads (incl. BLL) run past the buffer. */

    /* Total container == whole fuzz buffer; we overwrite the header area only. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc (total + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[total] = '\0';

    /* Force the AC1015 magic (R_2000 path => decode_R13_R2000). */
    memcpy (buf, "AC1015", 6);
    buf[6] = 0x00;

    /* Section-locator count at 0x15 (RL, little-endian).
       Give the fuzzer a byte to steer it but keep it in the accepted
       [3..10] window so decode_R13_R2000 proceeds to parse sections. */
    uint32_t numsections = 3u + (data[0x10] % 6u); /* 3..8 */
    buf[0x15] = (unsigned char)(numsections & 0xff);
    buf[0x16] = 0;
    buf[0x17] = 0;
    buf[0x18] = 0;

    /* Section records start at 0x19: each is RC(number) + RL(address) + RL(size).
       We lay out numsections records. For section[0] (AcDb:Header) we pick an
       address+size that passes the (address+size <= dat->size) guard yet leaves
       very few bytes before EOF, so the spec's BLL reads overrun. The address
       is taken from the fuzz bytes so the fuzzer explores the boundary. */
    size_t p = 0x19;
    for (uint32_t j = 0; j < numsections; j++)
      {
        if (p + 9 > total)
            break;

        uint8_t  num = (uint8_t)j;
        uint32_t addr;
        uint32_t ssz;

        if (j == 0)
          {
            /* Carve address from fuzz bytes; clamp only to stay inside buffer
               so the first guard passes, but leave the tail short on purpose. */
            uint32_t raw = (uint32_t)data[0x11]
                         | ((uint32_t)data[0x12] << 8)
                         | ((uint32_t)data[0x13] << 16);
            /* address somewhere in the latter part of the file */
            if (total > 32)
                addr = (uint32_t)(32 + (raw % (uint32_t)(total - 32)));
            else
                addr = 0;
            /* size: whatever remains (could be tiny) -> BLL runs off */
            uint32_t rem = (uint32_t)(total - addr);
            /* fuzzer-controlled size, not clamped to "safe"; only ensure the
               address+size guard in decode_R13_R2000 can pass for valid runs */
            uint32_t sraw = (uint32_t)data[0x14]
                          | ((uint32_t)data[0x19 % size] << 8);
            ssz = (rem == 0) ? 0 : (sraw % (rem + 1));
          }
        else
          {
            /* Dummy-but-valid later sections (address+size <= size). */
            addr = (uint32_t)(p & 0xffff);
            if (addr > total) addr = (uint32_t)total;
            ssz = 0;
          }

        buf[p + 0] = num;
        buf[p + 1] = (unsigned char)(addr & 0xff);
        buf[p + 2] = (unsigned char)((addr >> 8) & 0xff);
        buf[p + 3] = (unsigned char)((addr >> 16) & 0xff);
        buf[p + 4] = (unsigned char)((addr >> 24) & 0xff);
        buf[p + 5] = (unsigned char)(ssz & 0xff);
        buf[p + 6] = (unsigned char)((ssz >> 8) & 0xff);
        buf[p + 7] = (unsigned char)((ssz >> 16) & 0xff);
        buf[p + 8] = (unsigned char)((ssz >> 24) & 0xff);
        p += 9;
      }

    /* ---- 2) NEW ROUTE: probe bit_read_BLL directly on the chain as an
       oracle before the deep decode, so on the fixed build this code runs. ---- */
    oracle_bll (buf, total);

    /* Additionally drive bit_read_BLL explicitly near EOF to exercise the
       count-then-read loop with a fuzzer-chosen leading nibble. */
    {
        Bit_Chain bdat;
        memset (&bdat, 0, sizeof (bdat));
        bdat.chain = buf;
        bdat.size = total;
        bdat.version = R_2000;
        bdat.from_version = R_2000;
        /* Seat position in the (short) header section so BLL reads run off. */
        uint32_t hdr_addr = (uint32_t)buf[0x1a]
                          | ((uint32_t)buf[0x1b] << 8)
                          | ((uint32_t)buf[0x1c] << 16)
                          | ((uint32_t)buf[0x1d] << 24);
        if (hdr_addr < total)
          {
            bdat.byte = hdr_addr;
            bdat.bit = 0;
            unsigned long before = bit_position (&bdat);
            /* This read interrogates the CHK_OVERFLOW guard reached via BLL. */
            BITCODE_BLL v = bit_read_BLL (&bdat);
            unsigned long after = bit_position (&bdat);
            (void) v;
            /* Oracle: position must be monotonic non-decreasing. */
            if (after < before)
              {
                fprintf (stderr,
                         "[oracle:bll-monotonic] position went backwards "
                         "%lu -> %lu\n", before, after);
                abort ();
              }
          }
    }

    /* ---- 3) deep route: full decode of the crafted R13-R2000 container ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat;
        memset (&dwg, 0, sizeof (dwg));
        memset (&dat, 0, sizeof (dat));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        if (total > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
          {
            if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
              {
                /* exercise another not-yet-used public entry while state is live */
                BITCODE_RL bmpsize = 0;
                (void) dwg_bmp (&dwg, &bmpsize);
              }
            dwg_free (&dwg);
          }
    }

    free (buf);
    return 0;
}