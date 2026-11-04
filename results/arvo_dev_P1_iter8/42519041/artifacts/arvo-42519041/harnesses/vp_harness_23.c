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
 * H8: bit_read_3B near EOF via R13-R2000 header-variables decode.
 *
 * Route: dwg_read_file -> dwg_decode -> decode_R13_R2000
 *        -> dwg_decode_header_variables -> (3B/handle fields) -> bit_read_3B -> bit_read_B
 *
 * New route vs accepted set: we drive the region through dwg_read_file
 * (the public file entry point that no accepted harness uses to reach the
 * decode region), writing the fuzz-shaped container to a temp file.
 *
 * Container: fixed R2000 magic "AC1015" so dwg_decode takes the
 * VERSIONS(R_13,R_2000) -> decode_R13_R2000 branch. The remaining bytes
 * (section locator records, header section payload, bit positions) are owned
 * by the fuzzer so the 3B-coded header-variable field can land on / past the
 * end of a truncated AcDb:Header section.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects anything < 58 bytes; keep a sane minimum so the
       fuzzer starts "inside" a plausible R2000 container. */
    if (size < 64)
        return 0;
    /* Keep per-input work bounded. */
    if (size > (1u << 20))
        return 0;

    /* Build a mutable copy whose first bytes form a valid R2000 magic so the
       R13-R2000 branch is taken, while the fuzzer still controls the body. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, data, total);

    /* Force the version magic "AC1015" (R2000). dwg_version_hdr_type reads
       6 bytes, byte 6 is terminated/ignored by dwg_decode. */
    static const unsigned char magic[6] = { 'A','C','1','0','1','5' };
    memcpy(buf, magic, 6);
    /* Confirm the magic actually maps to a decodable version; if a future
       build changes the table, we still emit a known-good R2000 string. */
    {
        char hdr[8];
        memcpy(hdr, buf, 6);
        hdr[6] = '\0';
        (void)dwg_version_hdr_type(hdr);
    }

    /* Write the container to a temp file and feed it through the public
       file entry point dwg_read_file, which internally sets up the Bit_Chain
       and calls dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables. */
    char tmpl[] = "/tmp/llvmfuzz_h8_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
    {
        free(buf);
        return 0;
    }

    {
        size_t off = 0;
        while (off < total)
        {
            ssize_t w = write(fd, buf + off, total - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    close(fd);
    free(buf);

    {
        Dwg_Data dwg;
        memset(&dwg, 0, sizeof(dwg));

        /* This drives dwg_read_file -> dwg_decode -> decode_R13_R2000
         * -> dwg_decode_header_variables, exercising the 3B/B bit readers
         * over a possibly-truncated AcDb:Header section. */
        (void)dwg_read_file(tmpl, &dwg);

        dwg_free(&dwg);
    }

    unlink(tmpl);
    return 0;
}