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
 * H3: drive dwg_decode_header_variables via the R2004/R2007 (paged/compressed)
 * section layout branch of dwg_decode, rather than the plain R13-R2000 branch
 * that the recorded PoC exercises.
 *
 * Route:
 *   dwg_decode  (AC1018 / AC1021 magic)
 *     -> decode_R2004 / decode_R2007
 *       -> read_2004_section_header / read_2007_section_header
 *         -> dwg_decode_header_variables
 *           -> bit_read_B   (same unchecked over-read site)
 *
 * We must keep the reference harness's byte->API mapping for the main input:
 * pass (data, size) to dwg_decode via a Bit_Chain exactly as llvmfuzz.c does.
 * But we splice a fixed R2004/R2007 magic into the first 6 bytes so the
 * library starts inside that dialect branch straight away, instead of having
 * to mutate its way there. The fuzzer owns everything after the magic, which
 * includes the r2004 file header, section map/info, and the (de)compressed
 * header-vars bytes -- all the controlling fields named in the root cause.
 *
 * NEW ROUTE vs the accepted set: those harnesses still enter via dwg_decode
 * but we deliberately force the R2004 / R2007 entry branch chosen per-input,
 * and -- to call a project function not yet in the accepted set -- we also
 * invoke bit_read_bits on the raw chain as a secondary, independent probe of
 * the same unchecked bit-reader guard (bit_read_bits is in the 'not yet
 * exercised' list and calls bit_read_B internally).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode itself requires at least 58 bytes before it does anything. */
    if (size < 64)
        return 0;

    /* Choose the dialect branch from one fuzz byte, but give the fuzzer the
       whole range by only using it to pick among the paged-layout versions. */
    const char *magic;
    switch (data[0] & 1)
    {
    case 0:  magic = "AC1018"; break; /* R2004 -> decode_R2004 */
    default: magic = "AC1021"; break; /* R2007 -> decode_R2007 */
    }

    /* Build a mutable copy so we can splice the fixed magic without re-encoding
       the rest. The remainder of the buffer is the fuzzer's payload verbatim:
       r2004 file header, section map/info, compressed header section, etc. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    memcpy(buf, magic, 6);   /* first 6 bytes = version magic */

    /* ---- Primary route: full decode through the paged-section layout. ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat;
        memset(&dwg, 0, sizeof(dwg));
        memset(&dat, 0, sizeof(dat));
        dat.chain = buf;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        /* dwg_decode takes dwg->header.from_version from the magic we spliced,
           then branches into decode_R2004 / decode_R2007 which set up the
           str_dat/hdl_dat chains and call dwg_decode_header_variables -> the
           unchecked bit_read_B over-read site on a path the R13-R2000 fix did
           not touch. */
        (void)dwg_decode(&dat, &dwg);
        dwg_free(&dwg);
    }

    /* ---- Secondary route: independent probe of bit_read_bits. ----
       bit_read_bits (not exercised by the accepted set) loops bit_read_B over
       a caller-supplied bit count; it trusts CHK_OVERFLOW exactly like the
       crash site. Drive it with a fuzzer-controlled bit length and cursor so
       it can run off the end of the same buffer via the same guard gap. */
    {
        Bit_Chain bdat;
        memset(&bdat, 0, sizeof(bdat));
        bdat.chain = buf;
        bdat.size = size;

        /* Carve a start byte position and a bit length from the payload,
           without clamping into the "safe" interior -- let the fuzzer push
           the cursor onto / past the boundary. */
        unsigned long startbyte =
            ((unsigned long)data[1] | ((unsigned long)data[2] << 8));
        if (startbyte > size)
            startbyte = size;              /* dwg_decode's own guard allows ==size */
        unsigned long nbits =
            ((unsigned long)data[3] | ((unsigned long)data[4] << 8));

        bdat.byte = startbyte;
        bdat.bit = data[5] & 7;

        if (nbits > 0 && nbits <= 4096)
        {
            BITCODE_TF got = bit_read_bits(&bdat, nbits);
            if (got)
                free(got);
        }
    }

    free(buf);
    return 0;
}