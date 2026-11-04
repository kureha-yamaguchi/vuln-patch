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

/* Build an R13-R2000 (AC1015) DWG container in-harness, splice fuzz bytes into
 * the fields that steer decode_R13_R2000 -> dwg_decode_header_variables, so a
 * 4BITS-typed spec field can land at a truncated buffer edge. Then drive the
 * whole thing through the file-based public entry dwg_read_file -- a route this
 * set has not walked -- so on a fixed build the fuzzer explores from there. */

static int write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough to carve header steering fields + payload. */
    if (size < 16)
        return 0;

    /* ---- Carve controlling fields from the fuzz bytes ---- */
    /* numsections: libredwg accepts 3..10 for R13_R2000; give it the raw
       low nibble range plus bias, but let the fuzzer push it to edges too. */
    uint32_t numsections = data[0];            /* full range: tests bounds checks */
    uint32_t trunc_off   = ((uint32_t)data[1] << 8) | data[2]; /* truncation point */
    uint32_t sec0_addr   = ((uint32_t)data[3] << 8) | data[4];
    uint32_t sec0_size   = ((uint32_t)data[5] << 8) | data[6];

    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    /* ---- Assemble the DWG container in memory ---- */
    /* Layout mirrors the PoC's R13_R2000 reader expectations:
       [0..5]   magic "AC1015"
       [6..0x14] header.spec bytes (filled from payload)
       [0x15]    RL numsections
       then per-section: RC number, RL address, RL size
       then CRC, then the AcDb:Header section data (header_variables.spec). */

    size_t cap = 0x100 + payload_len + 256;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf)
        return 0;
    memset(buf, 0, cap);

    size_t pos = 0;
    /* Fixed magic selects dwg_version_hdr_type -> R_2000 (AC1015). */
    memcpy(buf, "AC1015", 6);
    pos = 6;

    /* Fill header.spec region [6..0x14] with payload-derived bytes so the
       6-byte-onward header reads are driven by the fuzzer. */
    {
        size_t need = 0x15 - 6;
        for (size_t i = 0; i < need; i++)
            buf[6 + i] = (i < payload_len) ? payload[i] : 0;
    }
    pos = 0x15;

    /* numsections as RL (little-endian) at 0x15. Full fuzzed range. */
    buf[pos++] = (uint8_t)(numsections & 0xff);
    buf[pos++] = (uint8_t)((numsections >> 8) & 0xff);
    buf[pos++] = (uint8_t)((numsections >> 16) & 0xff);
    buf[pos++] = (uint8_t)((numsections >> 24) & 0xff);

    /* Section locator records. Clamp loop count only to avoid unbounded write;
       the value WRITTEN into the file stays the raw fuzzed numsections so the
       library's own bounds checks (3<=n<=10) are exercised. */
    uint32_t nloop = numsections;
    if (nloop > 12) nloop = 12;   /* harness-side write guard only */
    for (uint32_t j = 0; j < nloop; j++) {
        if (pos + 9 >= cap) break;
        buf[pos++] = (uint8_t)j;                     /* section number (RC) */
        uint32_t addr = (j == 0) ? sec0_addr : (uint32_t)(0x80 + j * 16);
        uint32_t sz   = (j == 0) ? sec0_size : 16;
        buf[pos++] = (uint8_t)(addr & 0xff);
        buf[pos++] = (uint8_t)((addr >> 8) & 0xff);
        buf[pos++] = (uint8_t)((addr >> 16) & 0xff);
        buf[pos++] = (uint8_t)((addr >> 24) & 0xff);
        buf[pos++] = (uint8_t)(sz & 0xff);
        buf[pos++] = (uint8_t)((sz >> 8) & 0xff);
        buf[pos++] = (uint8_t)((sz >> 16) & 0xff);
        buf[pos++] = (uint8_t)((sz >> 24) & 0xff);
    }

    /* 2-byte CRC placeholder (will mismatch; decoder flags WRONGCRC but keeps
       going into the header_variables.spec path we want to exercise). */
    if (pos + 2 < cap) { buf[pos++] = 0; buf[pos++] = 0; }

    /* Splice the remaining payload as the AcDb:Header body, which is where the
       header_variables.spec bit reads (including bit_read_4BITS) consume data.
       We copy as much payload as fits, then TRUNCATE the file at trunc_off so
       the 4BITS/B reads can run off the end. */
    {
        size_t body_start = pos;
        size_t avail = cap - body_start;
        size_t ncopy = payload_len < avail ? payload_len : avail;
        if (ncopy) memcpy(buf + body_start, payload, ncopy);
        pos = body_start + ncopy;
    }

    /* Minimum file size the decoder insists on is 58; respect it, else bail. */
    size_t total = pos;

    /* Apply fuzzer-chosen truncation to place a 4BITS field at the edge, but
       keep >= 58 so dwg_decode proceeds past its size gate. */
    {
        size_t t = trunc_off % (total + 1);
        if (t >= 58 && t < total)
            total = t;
    }
    if (total < 58) {
        free(buf);
        return 0;
    }

    /* ---- Drive through the FILE-based public entry dwg_read_file ---- */
    /* This is the new route: dwg_read_file -> (slurp) -> dwg_decode ->
       decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_4BITS. */
    char path[] = "/tmp/llvmfuzz_h5_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        free(buf);
        return 0;
    }
    if (write_all(fd, buf, total) != 0) {
        close(fd);
        unlink(path);
        free(buf);
        return 0;
    }
    close(fd);
    free(buf);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    int err = dwg_read_file(path, &dwg);

    /* Metamorphic oracle: numsections recorded by the decoder must never
       exceed the hard cap the decoder itself enforces (10) when it returns
       non-critical. A correct decoder that accepted the header can never leave
       a numsections outside [3,10] for the R13_R2000 path. */
    if (err < DWG_ERR_CRITICAL) {
        BITCODE_RL ns = dwg.header.numsections;
        if (dwg.header.version >= R_13 && dwg.header.version <= R_2000) {
            if (ns != 0 && (ns < 3 || ns > 10)) {
                fprintf(stderr,
                    "[oracle:numsections] accepted R13-R2000 with numsections=%u out of [3,10]\n",
                    (unsigned)ns);
                abort();
            }
        }
    }

    dwg_free(&dwg);
    unlink(path);
    return 0;
}