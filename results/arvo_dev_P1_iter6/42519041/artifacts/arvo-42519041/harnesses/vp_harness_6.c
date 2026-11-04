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

/* Route: dwg_read_file -> dwg_decode -> decode_R2007 -> read_2007 object
 * decoding -> obj_string_stream -> bit_read_B.
 *
 * We open a NEW entry point (dwg_read_file) that no accepted harness uses,
 * and force the AC1021 (R2007) dialect so the str-stream path is taken.
 * The fuzzer owns everything after the 6-byte magic, so it controls the
 * section map / object bitsize fields that drive str->byte out of bounds. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects files < 58 bytes; need room for a real R2007 header. */
    if (size < 64 || size > (1 << 20))
        return 0;

    /* Build the container: fixed AC1021 magic, fuzzer-owned remainder.
     * We splice the magic over the first bytes so the R2007 branch is taken
     * regardless of what the fuzzer mutated there. The rest (section map,
     * page map, object stream, bitsize fields) stays fuzzer-controlled. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, data, total);

    /* Force R2007 magic "AC1021" -> selects VERSION(R_2007) in dwg_decode. */
    memcpy(buf, "AC1021", 6);
    /* Byte 6/7: codepage/maintenance marker area in real DWGs; leave byte 6
     * as a benign value so the version-string parse is clean. */
    buf[6] = 0x00;

    /* Write to a temp file to drive the new entry point dwg_read_file.
     * This exercises the open/read/sniff path that the dwg_decode-only
     * harnesses never touch, before reaching the anchored decode region. */
    char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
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

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    /* Public entry point: parses, sniffs format, and for "AC..." input routes
     * into dwg_decode -> decode_R2007. On the way to obj_string_stream the
     * R2007 object stream computes str->byte from a fuzzer-controlled
     * obj->bitsize; a short/truncated stream lets bit_read_B over-read. */
    int err = dwg_read_file(tmpl, &dwg);
    (void)err;

    /* dwg_read_file owns everything it allocated into dwg; free it fully. */
    dwg_free(&dwg);

    unlink(tmpl);
    return 0;
}