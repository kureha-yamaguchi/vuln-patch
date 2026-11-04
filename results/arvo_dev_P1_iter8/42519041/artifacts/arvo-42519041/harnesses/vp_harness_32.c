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

/* Carve a R2004 (AC1018) container from the fuzz bytes.
 *
 * Route: dwg_read_file / dwg_decode -> decode_R2004 ->
 *        read_2004_section_header -> dwg_decode_header_variables ->
 *        bit_read_B  (the sibling over-read site, H4)
 *
 * We force the version magic to AC1018 so dwg_decode takes the
 * VERSION (R_2004) { return decode_R2004 (dat, dwg); } branch, a
 * DIFFERENT entry branch than the R13-R2000 path that produced the
 * recorded PoC. The fuzzer owns the compressed bytes and the declared
 * section sizes that read_2004_section_header trusts, so a short
 * decompressed AcDb:Header section drives the same unchecked bit
 * readers past the end of the buffer.
 */

static int write_tmp(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    if (len)
        fwrite(buf, 1, len, f);
    fclose(f);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails if size < 58; keep a sane minimum for the
       R2004 file header which lives in the first ~128 bytes. */
    if (size < 128)
        return 0;

    /* Build the container in the harness: splice fuzz bytes behind a
       fixed R2004 magic so the library starts inside the right dialect.
       We keep (data,size)'s byte->API mapping (raw buffer to dwg_decode)
       intact for the tail, only stamping the leading version code and
       R2004-selecting fields. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[total] = '\0';

    /* Force the AC1018 (R_2004) magic so dwg_version_hdr_type picks the
       R_2004 branch in dwg_decode. The remaining bytes (file header,
       page map, section map, compressed AcDb:Header) stay fuzzer-owned
       so the declared / decompressed sizes that read_2004_section_header
       trusts are driven from the input. */
    memcpy(buf, "AC1018", 6);
    buf[6] = '\0';

    /* ---- Anchor route: in-memory dwg_decode on the R2004 container.
       This reaches decode_R2004 -> read_2004_section_header ->
       dwg_decode_header_variables -> bit_read_B. ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
            (void)dwg_decode(&dat, &dwg);

        dwg_free(&dwg);
    }

    /* ---- New route: dwg_read_file. No accepted harness calls it; it
       opens and reads the file, building the Bit_Chain itself, then runs
       the same decode_R2004 path. This exercises the file-based entry
       point into the region on the fixed build (where the in-memory
       crash is gone) and on the vulnerable build drives the identical
       short-section over-read via a different caller. ---- */
    {
        char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            close(fd);
            if (write_tmp(tmpl, buf, total) == 0) {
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