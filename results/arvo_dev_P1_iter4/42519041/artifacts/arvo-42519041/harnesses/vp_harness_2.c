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

/* H3: reach dwg_decode_header_variables via the R2007 route:
 *   dwg_decode (AC1021 magic) -> decode_R2007 -> read_2007_section_header
 *     -> dwg_decode_header_variables -> bit_read_B past section end.
 *
 * New route vs. accepted harnesses:
 *   - R2007 dialect (magic 'AC1021') instead of R13-R2000 'AC1015'
 *   - also calls dwg_read_file (uncovered public entry point) which no
 *     accepted harness calls, driving the same bytes through a file path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough bytes to both form an R2007 header and leave payload. */
    if (size < 128)
        return 0;

    /* Build an R2007 container. The reference harness passes (data,size)
     * raw to dwg_decode; here we construct the dialect prefix so the
     * fuzzer starts inside the R2007 branch, then splice the fuzz bytes
     * into the file-header / page-map fields that steer section sizes. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Overwrite the 6-byte version magic with R2007 'AC1021' so
     * dwg_version_hdr_type() selects R_2007 and dwg_decode dispatches
     * to decode_R2007. Everything after byte 6 stays attacker-controlled
     * so the fuzzer owns the R2007 file-header, page map and section map
     * (and therefore the header-variables section buffer size). */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    /* Route 1: in-memory decode (anchored path into the region). */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        /* Same bytes->API mapping as the reference harness: feed the
         * buffer straight to dwg_decode, no length prefix, no re-encode. */
        (void)dwg_decode(&dat, &dwg);
        dwg_free(&dwg);
    }

    /* Route 2: public file entry point dwg_read_file -> dwg_decode.
     * This is a project function no accepted harness calls, giving a
     * distinct caller frame above dwg_decode / decode_R2007. Only reached
     * on the fixed build (route 1 crashes first on the vulnerable build),
     * so the fuzzer can explore from here once the symptom is fixed. */
    {
        char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0)
        {
            ssize_t w = write(fd, buf, total);
            close(fd);
            if (w == (ssize_t)total)
            {
                Dwg_Data dwg2;
                memset(&dwg2, 0, sizeof(dwg2));
                (void)dwg_read_file(tmpl, &dwg2);
                dwg_free(&dwg2);
            }
            unlink(tmpl);
        }
    }

    free(buf);
    return 0;
}