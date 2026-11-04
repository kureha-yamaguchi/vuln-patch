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

/* Drive the same fuzz bytes two ways:
 *   (A) ANCHOR: exactly like the reference harness, pass (data,size) to
 *       dwg_decode when the buffer starts with "AC". The recorded PoC
 *       (AC1015...) reaches decode_R13_R2000 -> dwg_decode_header_variables
 *       -> bit_read_B here, unchanged.
 *   (B) EXPLORE (H2): build an R2007 (AC1021) container in the harness and
 *       splice the fuzz bytes into the header-section-bearing regions so the
 *       fuzzer can drive dwg_decode -> decode_R2007 -> read_r2007_meta_data
 *       -> read_2007_section_header -> dwg_decode_header_variables -> bit_read_B,
 *       a route no accepted harness takes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* ---- (A) ANCHOR: reference byte-to-API mapping, verbatim ---- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size  = size;
        dat.byte  = 0;
        dat.bit   = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
            {
                /* non-critical: let the lib own what it owns, just free dwg */
            }
        dwg_free (&dwg);
    }

    /* ---- (B) EXPLORE H2: synthesize an R2007 container ---- */
    /* Build a buffer whose magic is "AC1021" so dwg_decode dispatches into
     * decode_R2007. The R2007 file header lives at 0x80 (RS-encoded). We give
     * the fuzzer full control over the bytes following the magic so its
     * mutations of the PoC can steer the page map / section map / section
     * size fields that read_2007_section_header trusts, letting the per-bit
     * header-var readers run the cursor off the decompressed buffer end. */
    {
        /* Minimum sane size for R2007 dispatch inside dwg_decode is 58. We
         * allocate a comfortable container and copy the fuzz payload after the
         * magic so section/page size fields come straight from the input. */
        size_t payload = size;
        size_t total   = payload + 0x80;   /* leave room for the file header region */
        unsigned char *buf = (unsigned char *)malloc (total + 1);
        if (!buf)
            return 0;
        memset (buf, 0, total + 1);

        /* R2007 magic: "AC1021" + maintenance/codepage bytes */
        memcpy (buf, "AC1021", 6);
        buf[6] = 0x00;
        buf[7] = 0x00;
        /* Splice the whole fuzz payload starting right after the preamble.
         * This overlays the R2007 file header (which begins near 0x80) and
         * all the RS/paged section-map/section-header size fields with
         * fuzzer-controlled bytes — do NOT clamp them. */
        {
            size_t off = 8;
            size_t n = total - off;
            if (n > payload)
                n = payload;
            memcpy (buf + off, data, n);
            /* also duplicate payload near the 0x80 file-header anchor so the
             * meta-data reader at that fixed offset sees fuzzed size fields */
            if (total > 0x80)
            {
                size_t m = total - 0x80;
                if (m > payload)
                    m = payload;
                memcpy (buf + 0x80, data, m);
            }
        }

        {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = buf;
            dat2.size  = total;
            dat2.byte  = 0;
            dat2.bit   = 0;
            /* This is the H2 route: R2007 -> read_2007_section_header ->
             * dwg_decode_header_variables -> bit_read_B over a decompressed,
             * heap-sized buffer. */
            (void) dwg_decode (&dat2, &dwg2);
            dwg_free (&dwg2);
        }

        free (buf);
    }

    return 0;
}