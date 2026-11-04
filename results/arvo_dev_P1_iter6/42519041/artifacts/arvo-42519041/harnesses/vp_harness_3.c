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
 * H3: read_2007_section_header route.
 *
 * Route taken here (distinct from the accepted set which drives the generic
 * dwg_decode in-memory API):
 *   dwg_read_file  ->  dwg_decode  ->  decode_R2007  ->  read_2007_section_header
 *                                               ->  dwg_decode_header_variables
 *                                               ->  bit_read_B ...
 *
 * The reference harness and the accepted harnesses all feed bytes to dwg_decode
 * via an in-memory Bit_Chain.  This harness instead writes the fuzzer-owned
 * bytes to a temp file and drives the FILE entry point dwg_read_file() — a
 * public API none of the accepted harnesses call.  That path mmaps/reads the
 * file into a Bit_Chain and dispatches on the version magic.
 *
 * We force the AC1021 (R2007) dialect by overwriting the first 6 magic bytes
 * in-place, so the library takes the decode_R2007 branch and reaches
 * read_2007_section_header -> dwg_decode_header_variables, driving the same
 * unchecked bit_read_* position overflow from a different caller.  The rest of
 * the bytes (file header, section descriptors, compressed stream) are owned by
 * the fuzzer so section/page sizes and the header stream length are free.
 */

static const char magic_r2007[6] = { 'A', 'C', '1', '0', '2', '1' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects files < 58 bytes; need room for the forced magic
       plus some r2007 header material. */
    if (size < 128)
        return 0;

    /* Build a mutable copy and stamp the R2007 magic over the front so the
       decoder dispatches to decode_R2007 regardless of what the PoC/mutation
       carried.  Keep every other byte exactly as the fuzzer produced it so
       section descriptors, page sizes and the header-variables stream are all
       fuzzer-controlled. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen);
    if (!buf)
        return 0;
    memcpy(buf, data, buflen);
    memcpy(buf, magic_r2007, sizeof(magic_r2007));
    /* AC1021 header expects byte 6 == 0x00, byte 7 == 0x00 typically; leave
       those to the fuzzer but ensure byte 6 is terminator-ish is NOT required
       by dwg_decode (it only reads 6 magic bytes), so don't force them. */

    /* Write to a temp file and drive the public FILE entry point. This is a
       different route into the region than the in-memory dwg_decode harnesses. */
    char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
    {
        free(buf);
        return 0;
    }

    {
        size_t off = 0;
        while (off < buflen)
        {
            ssize_t w = write(fd, buf + off, buflen - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    /* flush to disk before reopening by name */
    close(fd);
    free(buf);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    /* Public FILE API: reads the file into a Bit_Chain and calls dwg_decode,
       which for AC1021 magic enters decode_R2007 ->
       read_2007_section_header -> dwg_decode_header_variables -> bit_read_B. */
    int err = dwg_read_file(tmpl, &dwg);

    (void)err;
    dwg_free(&dwg);

    unlink(tmpl);
    return 0;
}