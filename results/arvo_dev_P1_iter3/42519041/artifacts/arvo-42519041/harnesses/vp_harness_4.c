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
 * H4 harness: drive the SAME (data,size) bytes into dwg_decode via the
 * dwg_read_file public entry point (writing the fuzz bytes to a temp file),
 * rather than the reference harness's direct dwg_decode(&dat,...) call.
 *
 * This opens a NEW ROUTE into the region:
 *   dwg_read_file -> dwg_decode -> decode_R13_R2000
 * which no accepted harness currently takes (they all pass an in-memory
 * Bit_Chain to dwg_decode). dwg_read_file sets up the Bit_Chain itself
 * (its own allocation, its own size/chain), so the heap buffer whose
 * end the AuxHeader readers over-run is a DIFFERENT allocation shaped by
 * the file-reading path -- exercising the SAME root-cause assumption
 * (section address/size trusted, per-read bound missing) at the
 * SECTION_AUXHEADER_R2000 decode site from decode_R13_R2000.
 *
 * The PoC bytes-to-API mapping is preserved: the raw fuzz buffer is the
 * file content (DWG magic 'AC1015' at offset 0), exactly as the reference
 * harness feeds dat.chain = data; dat.size = size to dwg_decode.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg;

    /* dwg_decode bails if size < 58; keep a lower bound so the temp file
       is at least plausibly a DWG and we actually reach decode_R13_R2000. */
    if (size < 58)
        return 0;

    /* Only drive the DWG path; the magic gate in dwg_decode wants 'AC'. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Write the fuzz bytes verbatim to a temp file, then hand the file to
       the real public API dwg_read_file(). This is a route no accepted
       harness takes. */
    char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w;
            /* write() from unistd; declared via common/system headers. */
            extern long write(int, const void *, unsigned long);
            w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    {
        extern int close(int);
        close(fd);
    }

    memset(&dwg, 0, sizeof(dwg));

    /* Real public API entry point: dwg_read_file -> dwg_decode ->
       decode_R13_R2000 -> AuxHeader block / dwg_decode_header_variables ->
       bit_read_* -> bit_read_B. */
    (void)dwg_read_file(tmpl, &dwg);

    dwg_free(&dwg);

    {
        extern int unlink(const char *);
        unlink(tmpl);
    }

    return 0;
}