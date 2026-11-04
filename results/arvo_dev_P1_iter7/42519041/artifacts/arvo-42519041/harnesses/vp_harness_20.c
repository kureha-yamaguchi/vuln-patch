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

/*
 * H7 route: drive the R13-R2000 header/object decode region through the
 * uncovered public entry point dwg_read_file() instead of dwg_decode().
 *
 * dwg_read_file -> (reads file into Bit_Chain) -> dwg_decode ->
 *   decode_R13_R2000 -> object map -> dwg_decode_add_object -> entity spec
 *   -> bit_read_BT -> bit_read_B
 *
 * We build an "AC1015" (R_2000) container in the harness: fixed magic/version,
 * a small header-locator table, and splice the fuzzer-owned bytes into the
 * body (object stream). The fuzzer owns the object-stream bytes, which is where
 * bit_read_BT (thickness flag) over-reads at byte==size on truncated entities.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode requires at least 58 bytes; we add our own fixed scaffold
       in front, so require a minimal fuzz payload. */
    if (size < 32)
        return 0;
    if (size > (1u << 20))
        return 0;

    /* ---- Build the container in memory ---------------------------------- */
    /* Layout mirrors the recorded PoC prefix:
         0x00: "AC1015" magic (6 bytes) + padding to 0x15
         0x15: numsections RL + section locator records
       We keep the fixed bytes that select the R_2000 dialect and splice the
       fuzz bytes into the section data / object area. */

    const size_t HDR = 0x80;              /* reserved fixed header area */
    size_t total = HDR + size;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    /* Magic: AC1015 == R_2000, which routes dwg_decode -> decode_R13_R2000. */
    memcpy(buf, "AC1015", 6);
    buf[6] = 0x00;
    buf[7] = 0x00;

    /* Mirror a few PoC header bytes (offset 8..0x14) so the header.spec parse
       at dat->byte=0x06 lands sensibly and dat->byte reaches 0x15. */
    buf[8]  = 0x01;
    buf[9]  = 0x41; /* 'A' */
    buf[10] = 0x43; /* 'C' */
    /* carve a couple of header-relevant bytes from the fuzz input so the
       fuzzer can steer the header.spec branch without clamping. */
    buf[11] = data[0];
    buf[12] = data[1];
    buf[13] = data[2];
    buf[14] = data[3];

    /* 0x15: numsections (RL). Use a small fuzz-controlled count, but keep it
       in the accepted [3,6] window most of the time so decode_R13_R2000 does
       not bail at the "Not enough / Too many sections" guards. The fuzzer can
       still drive it out of range. */
    {
        uint32_t nsec = 3 + (data[4] % 4); /* 3..6 */
        buf[0x15] = (uint8_t)(nsec & 0xff);
        buf[0x16] = (uint8_t)((nsec >> 8) & 0xff);
        buf[0x17] = (uint8_t)((nsec >> 16) & 0xff);
        buf[0x18] = (uint8_t)((nsec >> 24) & 0xff);

        /* Section locator records start at 0x19:
           each = RC number + RL address + RL size = 9 bytes.
           Point section[0] (AcDb:Header) and section[2] (AcDb:Handles /
           object map) addresses into the fuzzer-owned body so the object
           decode runs over fuzz bytes and can run off the end. */
        size_t rec = 0x19;
        for (uint32_t j = 0; j < nsec; j++)
        {
            /* number */
            buf[rec++] = (uint8_t)j;
            /* address: carve from fuzz bytes, biased into the body region so
               address+size can validly fit (or be made to overflow). */
            uint32_t addr = HDR +
                ((uint32_t)data[(5 + j * 2) % size] % (size ? size : 1));
            /* size: carve from fuzz bytes; left unclamped so address+size can
               hit exactly dat->size (the off-by-one the root cause names). */
            uint32_t ssize = (uint32_t)data[(6 + j * 2) % size];
            if ((size_t)addr > total) addr = (uint32_t)HDR;
            buf[rec++] = (uint8_t)(addr & 0xff);
            buf[rec++] = (uint8_t)((addr >> 8) & 0xff);
            buf[rec++] = (uint8_t)((addr >> 16) & 0xff);
            buf[rec++] = (uint8_t)((addr >> 24) & 0xff);
            buf[rec++] = (uint8_t)(ssize & 0xff);
            buf[rec++] = (uint8_t)((ssize >> 8) & 0xff);
            buf[rec++] = (uint8_t)((ssize >> 16) & 0xff);
            buf[rec++] = (uint8_t)((ssize >> 24) & 0xff);
        }
    }

    /* Copy the whole fuzz payload into the body region. This is the object /
       header-vars stream that bit_read_BT and friends walk; the fuzzer owns
       these bytes directly, so mutations of the PoC flow straight into the
       entity spec decoders. */
    memcpy(buf + HDR, data, size);

    /* ---- Route in via the uncovered public entry point: dwg_read_file ---- */
    /* dwg_read_file wants a path; use an in-tmpfs file, written and read fast.
       We let the library own/parse it exactly as a real on-disk DWG. */
    char path[64];
    snprintf(path, sizeof(path), "/tmp/llvmfuzz_h7_%d.dwg", (int)getpid());

    FILE *f = fopen(path, "wb");
    if (!f)
    {
        free(buf);
        return 0;
    }
    (void)!fwrite(buf, 1, total, f);
    fclose(f);
    free(buf);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    /* dwg_read_file reads the file into a Bit_Chain and calls dwg_decode,
       which (for AC1015) dispatches to decode_R13_R2000 -> object map ->
       dwg_decode_add_object -> entity spec -> bit_read_BT -> bit_read_B.
       This is the new route: a file-based ingest, not an in-memory dwg_decode. */
    int err = dwg_read_file(path, &dwg);

    if (err < DWG_ERR_CRITICAL)
        dwg_free(&dwg);
    else
        dwg_free(&dwg);

    unlink(path);
    return 0;
}