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

/* H6: obj_string_stream in the R2007 object string stream path.
 * Route: dwg_decode (R2007) -> decode_R2007 -> object decode
 *        -> obj_string_stream(str) -> bit_read_B
 *
 * We anchor on the reference harness's byte->API mapping (chain=data,
 * size=size, call dwg_decode) so the recorded PoC remains a valid seed,
 * but we force the version magic to an R2007 code (AC1021) so the
 * library takes the decode_R2007 branch instead of decode_R13_R2000.
 * The fuzzer owns everything after the magic, including the object
 * bitsize/size fields that drive str->byte to the old_size-old_byte
 * boundary inside obj_string_stream.
 *
 * We deliberately DO NOT take the pre-R13 branch (which has an
 * unrelated double-free in dwg_free teardown) -- the magic we stamp in
 * is always a modern (>= R_2004) code.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    /* dwg_decode bails if size < 58; keep a real minimum so we stay in
     * the decode path rather than the "too small" early return. */
    if (size < 128)
        return 0;

    /* Own copy so we can stamp the version magic without touching the
     * fuzzer's buffer; also gives us a NUL byte of slack. */
    buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Force an R2007 container so we drive decode_R2007 ->
     * read_2007_section_header -> dwg_decode_header_variables and the
     * object string stream (obj_string_stream). AC1021 == R_2007.
     * Carve one control byte from the fuzz input to optionally select
     * between R2007 and R2004 (both are modern, non-preR13 paths that
     * reach dwg_decode_header_variables / the bit readers), giving the
     * fuzzer the whole R2004/R2007 dialect range while staying off the
     * preR13 double-free teardown path. */
    {
        unsigned char sel = data[0];
        const char *magic;
        if (sel & 1)
            magic = "AC1021";   /* R_2007 : decode_R2007 */
        else
            magic = "AC1018";   /* R_2004 : decode_R2004 */
        memcpy (buf, magic, 6);
        buf[6] = '\0';
    }

    /* Validate the magic really resolves to a modern version; if a
     * library internal ever changed the mapping, skip rather than drive
     * an unexpected (possibly preR13) branch. This is also our "new
     * route" project call not used by the accepted set. */
    {
        char hdr[8];
        Dwg_Version_Type v;
        memcpy (hdr, buf, 6);
        hdr[6] = '\0';
        v = dwg_version_hdr_type (hdr);
        if (v < R_2004)
          {
            free (buf);
            return 0;
          }
    }

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Same anchored call as the reference harness, but into the R2004/
     * R2007 branch: this reaches read_2007_section_header /
     * read_2004_section_header -> dwg_decode_header_variables, and for
     * R2007 the object string stream obj_string_stream(str) ->
     * bit_read_B. The over-read assumption (cursor landing on
     * byte==size, or an undersized decompressed/streamed section) is the
     * same root cause as the R13-R2000 PoC. */
    (void)dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
    free (buf);
    return 0;
}