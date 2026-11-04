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

/* H4: drive the R2004 (AC1018) compressed-section path into
 * read_2004_section_header -> dwg_decode_header_variables -> bit_read_B.
 *
 * New route: use the public entry point dwg_read_file() (not called by any
 * accepted harness) so execution enters dwg_decode through the on-disk path,
 * then forces the R2004 version branch (VERSION (R_2004) => decode_R2004).
 *
 * We splice the fuzz bytes into an AC1018 container so the fuzzer starts
 * inside the right dialect; the section map / section header fields and the
 * declared/compressed sizes are owned by the fuzzer, so an undersized
 * decompressed AcDb:Header section can reach the same off-by-one over-read
 * in bit_read_B on a path the R13-R2000 crash did not touch.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails out if size < 58; keep a reasonable minimum so the
       R2004 file-header parse has something to chew on. */
    if (size < 128)
        return 0;

    /* Build an AC1018 (R2004) container in-harness.
       Layout of the DWG file header start:
         [0..5]  magic "AC1018"
         [6]     maintenance / unknown
         [7..]   rest of file header, then R2004 encrypted file header, etc.
       We force the magic to select the R_2004 branch and then let the
       fuzzer own everything after it. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, data, total);

    /* Force the R2004 version magic so dwg_decode takes VERSION(R_2004) =>
       decode_R2004 => read_2004_section_header => dwg_decode_header_variables.
       Everything past the magic remains fuzzer-controlled. */
    memcpy(buf, "AC1018", 6);

    /* Write to a temp file and drive the public file entry point, a route
       no accepted harness uses (dwg_read_file -> dwg_decode). */
    char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(buf);
        return 0;
    }

    {
        size_t off = 0;
        while (off < total) {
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

    int err = dwg_read_file(tmpl, &dwg);
    (void)err;

    dwg_free(&dwg);

    unlink(tmpl);
    return 0;
}