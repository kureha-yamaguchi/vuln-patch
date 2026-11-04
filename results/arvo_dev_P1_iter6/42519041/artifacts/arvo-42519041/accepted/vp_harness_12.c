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
 * H1: dwg_decode_header_variables via decode_R13_R2000.
 *
 * NEW ROUTE: reach the crash region through dwg_read_file() (file-based
 * public entry point, not yet exercised by any accepted harness), instead
 * of the in-memory dwg_decode() that the reference harness uses.
 *
 * dwg_read_file -> (reads file into Bit_Chain) -> dwg_decode ->
 *   decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B
 *
 * We keep the PoC byte->API mapping: the entire (data,size) buffer becomes
 * the file content verbatim, exactly as the original Bit_Chain.chain. We
 * force the 'AC1015' magic so the R13_R2000 branch is taken, and we splice
 * the fuzzer-owned bytes into the section-locator fields (numsections at
 * 0x15 and the subsequent section records) so that dat->byte can run off
 * the heap buffer during the header_variables.spec bit reads.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails at size < 58; need enough for the header + locators */
    if (size < 64)
        return 0;

    /* Build the container in the harness: copy the fuzz bytes so we can
       overwrite the fields that select the branch and shape the overrun. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force R13_R2000 dialect: magic "AC1015\0" (R_2000). This makes
       dwg_decode take the VERSIONS(R_13,R_2000) -> decode_R13_R2000 path. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '5';
    buf[6] = '\0';

    /*
     * Section-locator records begin at offset 0x15 (asserted in
     * decode_R13_R2000). Let the fuzzer own numsections (RL at 0x15) and
     * the per-section number/address/size triples that follow, so a layout
     * that passes the address+size<=dat->size check can still over-read
     * during the header_variables.spec parsing. We do NOT clamp them.
     *
     * We only nudge numsections into the accepted 3..6 window when the
     * fuzzer's raw value would be rejected outright, so most inputs still
     * reach dwg_decode_header_variables; otherwise we leave it untouched to
     * let mutations explore the >10 / <3 rejection edges too.
     */
    {
        uint32_t ns;
        memcpy(&ns, &buf[0x15], 4);
        /* steer a fraction of inputs into the valid-numsections window */
        if ((buf[0x3f] & 0x03) == 0) {
            ns = 3 + (buf[0x3e] % 4); /* 3..6 */
            memcpy(&buf[0x15], &ns, 4);
        }
    }

    /* Write the crafted container to a temp file and drive the file-based
       public API, which internally constructs the Bit_Chain and calls
       dwg_decode for us. This is the distinct route. */
    char tmpl[] = "/tmp/llvmfuzz_h1_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(buf);
        return 0;
    }

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, buf + off, size - off);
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

        /* dwg_read_file reads the file into a Bit_Chain then calls
           dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables
           -> bit_read_B. This exercises the exact crash region through a
           route (file open/read/size derivation) no accepted harness
           takes. */
        int err = dwg_read_file(tmpl, &dwg);

        /* Only free what the library owns; dwg_read_file populated dwg. */
        if (err < DWG_ERR_CRITICAL) {
            /* Decode succeeded enough to have usable state; touch a second
               public entry into the region for extra coverage before we
               tear down. dwg_bmp walks header-derived state. */
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp(&dwg, &bmpsize);
        }

        dwg_free(&dwg);
    }

    unlink(tmpl);
    return 0;
}