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

/*
 * H1: bit_read_BB sibling of the bit_read_B over-read.
 *
 * Route: build an R2000 (AC1015) container in the harness, splice the fuzz
 * bytes into the section-locator records and the AcDb:Header section payload,
 * and drive it through dwg_decode -> decode_R13_R2000 ->
 * dwg_decode_header_variables. Most header variables start with a BB
 * (bit_read_BD/BL/BS all begin with a 2-bit code), so a buffer that ends on
 * a BB-coded variable at bit offset 7 exercises bit_read_BB's identical
 * CHK_OVERFLOW guard gap (it reads chain[byte+1] when bit==7).
 *
 * NEW ROUTE vs. prior harnesses: before the anchored dwg_decode call we
 * exercise dwg_read_file (a public entry point not driven to this region by
 * the accepted set) on an in-memory temp file carved from the same bytes, so
 * on the fixed build the fuzzer explores the file-reading route too.
 */

/* We let the fuzzer own the whole container past the fixed magic/version
   prologue, and splice a scaffold so the R13-R2000 branch is taken with a
   plausible section locator. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 64)
        return 0;

    /* Build an R2000 container. Minimum dwg_decode size gate is 58 bytes;
       we keep the buffer at least as large as the fuzz input so the section
       address/size checks can pass. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen);
    if (!buf)
        return 0;
    memcpy(buf, data, buflen);

    /* Fixed AC1015 (R2000) magic -> selects the R13-R2000 branch in
       dwg_decode. The reference harness requires chain[0]=='A',chain[1]=='C'. */
    buf[0] = 'A'; buf[1] = 'C'; buf[2] = '1'; buf[3] = '0';
    buf[4] = '1'; buf[5] = '5';
    buf[6] = 0x00;

    /* header.spec consumes bytes 0x06 .. 0x14; leave those mostly to the
       fuzzer but keep the magic clean. The section-locator record count sits
       at offset 0x15 (an RL). Carve numsections into the valid 3..6 range so
       decode_R13_R2000 proceeds to parse the section records and reach
       dwg_decode_header_variables. */
    if (buflen > 0x15 + 4)
    {
        unsigned int nsec = 3u + (buf[0x15] & 0x03); /* 3..6 */
        buf[0x15] = (unsigned char)(nsec & 0xff);
        buf[0x16] = 0x00;
        buf[0x17] = 0x00;
        buf[0x18] = 0x00;

        /* section[0] = AcDb:Header. Its record layout right after the RL:
           number(RC) address(RL) size(RL). Give it an address that lands
           inside the buffer and a size that, combined, stays <= dat->size so
           the overflow guard in decode_R13_R2000 passes but the section is
           short relative to what header_variables.spec needs -- forcing the
           bit readers to walk off the end on a BB-coded variable. */
        size_t rec0 = 0x19; /* 0x15 + 4 */
        if (rec0 + 9 <= buflen)
        {
            /* number */
            buf[rec0 + 0] = buf[rec0 + 0]; /* fuzzer owns */
            /* address: carve a value that points past the locator table but
               inside the buffer. Keep it small so the section payload exists. */
            uint32_t addr = 0x40u + (uint32_t)(buf[rec0 + 1] & 0x1f);
            if (addr >= buflen)
                addr = (uint32_t)(buflen / 2);
            /* size: intentionally undersized vs. the full header-variable set,
               but address+size must not exceed dat->size. Let the fuzzer vary
               it within the remaining room. */
            uint32_t maxsz = (uint32_t)(buflen - addr);
            uint32_t fsize = ((uint32_t)buf[rec0 + 5]
                              | ((uint32_t)buf[rec0 + 6] << 8));
            if (fsize > maxsz)
                fsize = maxsz;
            buf[rec0 + 1] = (unsigned char)(addr & 0xff);
            buf[rec0 + 2] = (unsigned char)((addr >> 8) & 0xff);
            buf[rec0 + 3] = (unsigned char)((addr >> 16) & 0xff);
            buf[rec0 + 4] = (unsigned char)((addr >> 24) & 0xff);
            buf[rec0 + 5] = (unsigned char)(fsize & 0xff);
            buf[rec0 + 6] = (unsigned char)((fsize >> 8) & 0xff);
            buf[rec0 + 7] = (unsigned char)((fsize >> 16) & 0xff);
            buf[rec0 + 8] = (unsigned char)((fsize >> 24) & 0xff);
        }
    }

    /* ---- NEW ROUTE: drive the same bytes through dwg_read_file ----
       This public entry point is not driven to the region by the accepted
       harness set. Write the container to a temp file and decode it, so on
       the fixed build the fuzzer explores the file-reading path first. */
    {
        char tmpl[] = "/tmp/llvmfuzz_h1_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0)
        {
            FILE *f = fdopen(fd, "wb");
            if (f)
            {
                fwrite(buf, 1, buflen, f);
                fclose(f);
                Dwg_Data dwgf;
                memset(&dwgf, 0, sizeof(dwgf));
                if (dwg_read_file(tmpl, &dwgf) < DWG_ERR_CRITICAL)
                    dwg_free(&dwgf);
                else
                    dwg_free(&dwgf);
            }
            else
            {
                close(fd);
            }
            remove(tmpl);
        }
    }

    /* ---- ANCHOR: the in-memory decode that reaches the crash neighbourhood ----
       Same bytes-to-API mapping as the reference harness: chain=buf, size=buflen. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = buflen;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode(&dat, &dwg) < DWG_ERR_CRITICAL)
            dwg_free(&dwg);
        else
            dwg_free(&dwg);
    }

    free(buf);
    return 0;
}