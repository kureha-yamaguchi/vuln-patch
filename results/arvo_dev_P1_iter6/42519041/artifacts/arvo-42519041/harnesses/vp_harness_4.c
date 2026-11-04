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

/* H3: drive dwg_decode down the R2007 (AC1021) path so that
 *   dwg_decode -> decode_R2007 -> read_2007_section_header ->
 *   dwg_decode_header_variables -> bit_read_* run over a short/compressed
 *   header stream, exercising the same unchecked dat->byte assumption that
 *   bit_read_B makes on the R13-R2000 path.
 *
 * We keep the reference harness's byte-to-API mapping: the fuzz bytes ARE
 * the DWG buffer passed to dwg_decode. We only force the 6-byte version
 * magic to "AC1021" so the library takes the R2007 branch, and we carve one
 * explicit controlling field (the numsections / section-map locator at 0x15)
 * from the fuzz bytes without clamping it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects anything < 58 bytes outright. */
    if (size < 58)
        return 0;

    /* Make a mutable copy so we can splice the dialect magic in without
     * touching the caller's buffer. The copy is exactly size bytes, so any
     * over-read off the end is a real heap overflow just like the PoC. */
    unsigned char *buf = (unsigned char *)malloc (size);
    if (!buf)
        return 0;
    memcpy (buf, data, size);

    /* Force the R2007 dialect. The reference harness only enters dwg_decode
     * when chain[0]=='A' && chain[1]=='C'; we keep that invariant and set the
     * full version magic so dwg_version_hdr_type() selects R_2007. */
    memcpy (buf, "AC1021", 6);

    /* Carve one controlling field explicitly and let the fuzzer own its full
     * range: byte 0x07 (just past the magic) tweaks an early header byte that
     * the r2007 header/section-map parser consumes, so mutations here steer
     * the section layout the spec parser then over-reads. We derive it from
     * the tail of the input so PoC mutations propagate, but never clamp it. */
    if (size > 0x08) {
        /* leave the PoC's own bytes as the baseline; only perturb when the
         * fuzzer has grown the input, via XOR so the seed itself is preserved
         * on the first (PoC) execution where size==1014 and data==PoC. */
        buf[0x07] ^= (unsigned char)(data[size - 1]);
    }

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Real API call into the touched region, same as the reference harness. */
    int err = dwg_decode (&dat, &dwg);

    /* Oracle: after a non-critical decode, dat->byte must never have been
     * advanced past the buffer. If the library returns success-ish while
     * leaving the read cursor beyond dat->size, that is a position-overflow
     * the sanitizer might not have flagged (e.g. the last read landed exactly
     * at the boundary). This is true of any correct implementation. */
    if (err < DWG_ERR_CRITICAL) {
        if (dat.byte > dat.size) {
            fprintf (stderr,
                     "[oracle:r2007-pos-overflow] dat.byte=%lu > dat.size=%lu\n",
                     (unsigned long)dat.byte, (unsigned long)dat.size);
            abort ();
        }
    }

    dwg_free (&dwg);
    free (buf);
    return 0;
}