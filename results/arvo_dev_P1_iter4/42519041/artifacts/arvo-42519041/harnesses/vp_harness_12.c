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

/* R2007 magic 'AC1021' drives dwg_decode -> decode_R2007 ->
   read_2007_section_header -> dwg_decode_header_variables.
   We build the container magic ourselves and splice fuzz bytes into the
   rest of the file, then drive it through two routes:
     (1) dwg_read_file  -- a public entry point no accepted harness uses,
         which internally reaches dwg_decode via the file path;
     (2) dwg_decode     -- the in-memory anchor path for the PoC.
*/

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails out if dat->size < 58, so require a reasonable floor. */
    if (size < 64)
        return 0;

    /* Build an R2007 container. The magic/version header must be present for
       decode to select the R_2007 branch (decode_R2007). We emit the fixed
       'AC1021\0\0...' preamble and let the fuzzer own everything after it,
       including the section/page map fields that steer read_2007_section_header
       into dwg_decode_header_variables. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, buflen);
    buf[buflen] = '\0';

    /* Force the R2007 magic 'AC1021' so decode takes the R_2007 branch.
       dwg_version_hdr_type("AC1021") -> R_2007. Keep the rest fuzzer-owned. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';
    /* byte 6 onward stays whatever the fuzzer mutated; the library reads the
       file header / page-section map from there, controlling the header-vars
       section buffer size that bit_read_B overruns. */

    /* ---- Route 1: dwg_read_file (new public entry point, new route) ---- */
    {
        char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0)
        {
            ssize_t w = write(fd, buf, buflen);
            close(fd);
            if (w == (ssize_t)buflen)
            {
                Dwg_Data dwg_f;
                memset(&dwg_f, 0, sizeof(dwg_f));
                /* dwg_read_file -> (reads file) -> dwg_decode ->
                   decode_R2007 -> read_2007_section_header ->
                   dwg_decode_header_variables -> bit_read_B.
                   This is a route through the on-disk reader that no accepted
                   harness exercises. */
                (void)dwg_read_file(tmpl, &dwg_f);
                dwg_free(&dwg_f);
            }
            unlink(tmpl);
        }
    }

    /* ---- Route 2: in-memory dwg_decode anchor (keeps PoC mapping) ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = buflen;
        dat.byte = 0;
        dat.bit = 0;

        /* Same bytes-to-API mapping as the reference harness: feed
           (chain,size) straight to dwg_decode. With the R2007 magic this
           drives decode_R2007 -> read_2007_section_header ->
           dwg_decode_header_variables, where the header-vars spec keeps
           reading bits past the section-buffer end (root cause). */
        (void)dwg_decode(&dat, &dwg);
        dwg_free(&dwg);
    }

    free(buf);
    return 0;
}