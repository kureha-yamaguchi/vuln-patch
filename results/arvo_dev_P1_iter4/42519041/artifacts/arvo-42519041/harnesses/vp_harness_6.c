#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Build an R2000 (AC1015) container that steers decode_R13_R2000 into the
 * AuxHeader branch: numsections forced to 6 so that
 *   (dwg->header.numsections == 6 && dwg->header.version >= R_13c3)
 * is true, with a crafted section[5] (AcDb:AuxHeader) descriptor whose
 * address+size <= dat->size but whose bit reads run past the real content.
 * The fuzzer owns the section descriptors and the payload bytes.
 */

/* Write a 32-bit LE value */
static void put_rl(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough fuzz bytes to carve the section descriptors and payload. */
    if (size < 64)
        return 0;

    /* Total buffer: fixed header area up to the section locator records
     * (at 0x15), then numsections descriptors of 9 bytes each, a CRC (2),
     * and then the fuzz-owned payload acting as the AuxHeader section body.
     *
     * Layout:
     *   0x00..0x05  magic "AC1015"
     *   0x06..0x14  header.spec fields (decode reads from 0x06, asserts
     *               dat->byte == 0x15 afterwards). header.spec consumes
     *               exactly up to 0x15 for R2000; we fill with fuzz bytes
     *               except the few that must be structurally sane.
     *   0x15        numsections (RL) = 6
     *   0x19..      6 * 9 bytes of section descriptors
     *   then        RS crc
     *   then        payload (section bodies incl. AuxHeader)
     */

    const size_t HEADER_END = 0x15;      /* where numsections RL begins */
    const uint32_t NUMSEC = 6;
    const size_t DESC_OFF = HEADER_END + 4;        /* = 0x19 */
    const size_t DESC_SZ = (size_t)NUMSEC * 9;     /* 54 bytes */
    const size_t CRC_OFF = DESC_OFF + DESC_SZ;     /* after descriptors */
    const size_t PAYLOAD_OFF = CRC_OFF + 2;

    /* Payload supplied from fuzz bytes (after the first 32 control bytes we
     * reserve for descriptor crafting). */
    const size_t CTRL = 32;
    size_t payload_len = size - CTRL;
    /* Ensure dwg_decode's minimum file size (>= 58). */
    size_t total = PAYLOAD_OFF + payload_len;
    if (total < 58)
        total = 58;

    unsigned char *buf = (unsigned char *)calloc(1, total + 16);
    if (!buf)
        return 0;

    /* Magic AC1015 = R2000, which is >= R_13c3, numsections==6 -> aux branch. */
    memcpy(buf, "AC1015", 6);

    /* Fill the header-area and descriptor region base with fuzz bytes so that
     * header.spec sees attacker-controlled content, but keep the magic bytes. */
    {
        size_t fill = HEADER_END;
        for (size_t i = 6; i < fill; i++)
            buf[i] = data[(i) % CTRL];
    }

    /* numsections = 6 (RL) */
    put_rl(buf + HEADER_END, NUMSEC);

    /* Craft the 6 section descriptors. Each descriptor is:
     *   RC number (1 byte)
     *   RL address (4 bytes)
     *   RL size    (4 bytes)
     * The validity check is: address + size <= dat->size, else INVALIDDWG.
     * For the aux branch we want section[5] (SECTION_AUXHEADER_R2000) to have
     * address pointing near the end of buffer with a size such that
     * address+size <= total, yet the aux spec reads straddle the real bytes.
     */
    {
        uint32_t tot32 = (uint32_t)total;
        /* Place benign small sections 0..4 fully inside payload region. */
        for (uint32_t j = 0; j < 5; j++)
        {
            unsigned char *d = buf + DESC_OFF + (size_t)j * 9;
            d[0] = (unsigned char)j;                 /* number */
            /* address: somewhere inside payload, derived from fuzz bytes */
            uint32_t addr = (uint32_t)PAYLOAD_OFF +
                            (uint32_t)(data[j] % (payload_len ? payload_len : 1));
            uint32_t sz = (uint32_t)(data[5 + j] % 16);
            if (addr + sz > tot32)
            {
                sz = 0;
                if (addr > tot32)
                    addr = (uint32_t)PAYLOAD_OFF;
            }
            put_rl(d + 1, addr);
            put_rl(d + 5, sz);
        }

        /* section[5] = AcDb:AuxHeader: fuzzer owns address/size.
         * Carve from control bytes but clamp only to satisfy the single
         * overflow check (address+size<=total); leave the per-read bound
         * unconstrained, which is exactly the assumption under test. */
        unsigned char *d5 = buf + DESC_OFF + 5 * 9;
        d5[0] = 5; /* number (name set to "AcDb:AuxHeader") */

        uint32_t aux_addr =
            (uint32_t)PAYLOAD_OFF +
            ((uint32_t)data[10] | ((uint32_t)data[11] << 8));
        uint32_t aux_size =
            (uint32_t)data[12] | ((uint32_t)data[13] << 8);

        /* Keep address inside the real buffer. */
        if (aux_addr >= tot32)
            aux_addr = (uint32_t)PAYLOAD_OFF;
        /* Satisfy the only present validation: address + size <= dat->size.
         * Deliberately allow aux_size to reach right up to the end, so the
         * aux-header spec's many sequential bit reads overrun once dat->byte
         * advances past the real content near the end of buffer. */
        if ((uint64_t)aux_addr + aux_size > tot32)
            aux_size = tot32 - aux_addr;
        put_rl(d5 + 1, aux_addr);
        put_rl(d5 + 5, aux_size);
    }

    /* CRC field (2 bytes). decode will flag a mismatch but continue
     * (WRONGCRC is not critical), so the aux branch is still reached. */
    buf[CRC_OFF] = data[14];
    buf[CRC_OFF + 1] = data[15];

    /* Payload: fuzz-owned content for the section bodies (incl. AuxHeader). */
    if (payload_len)
    {
        size_t cpy = payload_len;
        if (PAYLOAD_OFF + cpy > total)
            cpy = total - PAYLOAD_OFF;
        memcpy(buf + PAYLOAD_OFF, data + CTRL, cpy);
    }

    /* ----- NEW ROUTE: drive the same crafted bytes through dwg_read_file -----
     * dwg_read_file is an uncovered public entry point into dwg_decode; it
     * exercises the file-reading path (size detection, chain alloc) before
     * reaching decode_R13_R2000. We run it first so that on a fixed build the
     * whole harness proceeds and the fuzzer can explore from here. */
    {
        char tmpl[] = "/tmp/llvmfuzz_auxXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0)
        {
            ssize_t wr = write(fd, buf, total);
            close(fd);
            if (wr == (ssize_t)total)
            {
                Dwg_Data fdwg;
                memset(&fdwg, 0, sizeof(fdwg));
                if (dwg_read_file(tmpl, &fdwg) < DWG_ERR_CRITICAL)
                {
                    BITCODE_RL bsz = 0;
                    (void)dwg_bmp(&fdwg, &bsz);
                }
                dwg_free(&fdwg);
            }
            unlink(tmpl);
        }
    }

    /* ----- ANCHOR: in-memory decode (same bytes-to-API mapping as the
     * reference harness: (chain,size) -> dwg_decode). This reproduces the
     * drive into decode_R13_R2000 -> AuxHeader -> dwg_decode_header_variables
     * -> bit_read_B along the aux branch. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
        {
            if (dwg_decode(&dat, &dwg) < DWG_ERR_CRITICAL)
            {
                BITCODE_RL bsz = 0;
                (void)dwg_bmp(&dwg, &bsz);
            }
        }
        dwg_free(&dwg);
    }

    free(buf);
    return 0;
}