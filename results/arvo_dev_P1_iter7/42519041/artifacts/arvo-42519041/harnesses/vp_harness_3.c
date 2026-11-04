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

/* H2: read_2007_section_header route.
 * Drive dwg_decode on an AC1021 (R2007) container so that
 * decode_R2007 -> read_r2007_meta_data -> read_2007_section_header
 * -> dwg_decode_header_variables -> bit_read_B runs over a
 * decompressed/RS-decoded buffer bounded only by CHK_OVERFLOW.
 *
 * We keep the reference harness's byte-to-API mapping: the fuzz bytes
 * ARE the DWG image, handed straight to dwg_decode. We only splice a
 * fixed R2007 magic over the first 6 bytes so the fuzzer starts inside
 * the AC1021 dialect, and we let its mutations drive the section/page
 * map size fields that feed the per-bit readers.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    /* dwg_decode rejects anything < 58 bytes; the R2007 file header
     * lives at 0x80 so we need a reasonable minimum to reach the
     * section-header decode at all. */
    if (size < 0x100)
        return 0;

    /* Own a mutable, NUL-padded copy so the library can scan freely
     * and so we can force the dialect magic. */
    buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Carve the controlling dialect decision explicitly, but do not
     * clamp the size/address fields the fuzzer owns: force the R2007
     * magic so decode_R2007 is taken. The remaining bytes (file header
     * at 0x80, pages/section-map size fields, the AcDb:Header section
     * payload) are left entirely to the fuzzer. */
    memcpy (buf, "AC1021", 6);

    /* Guard against the reference harness's input-format sniff: our
     * first two bytes are 'A','C', so dwg_decode is the chosen path. */

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Reaching the region is the point; let the overread fire inside
     * dwg_decode. We do not depend on the return value. */
    (void)dwg_decode (&dat, &dwg);

    /* Single, owned teardown. dwg_decode allocated into dwg; free it
     * exactly once. This is an R2007 drawing, so it does NOT go through
     * the preR13 free path that carries the unrelated double-free. */
    dwg_free (&dwg);

    free (buf);
    return 0;
}