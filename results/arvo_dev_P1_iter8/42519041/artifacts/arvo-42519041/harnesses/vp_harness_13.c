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
 * H5: drive the R2007 section/page decode path into
 *     dwg_decode_header_variables -> bit_read_B.
 *
 * Route: dwg_decode (AC1021) -> decode_R2007 -> read_2007_section_header
 *        -> dwg_decode_header_variables -> bit_read_B
 *
 * We keep the reference harness's byte-to-API mapping EXACTLY: the fuzz
 * bytes become dat.chain / dat.size verbatim and we call dwg_decode once.
 * The PoC (AC1015 / R2000) therefore still takes its original R13-R2000
 * branch and reproduces the anchor crash, while mutations that flip the
 * version magic to AC1021 (R2007) explore the sibling route through
 * read_2007_section_header.
 *
 * We force the input into the DWG branch (first two bytes "AC") so we never
 * fall into the DXF/JSON parsers, and we return early before any encode or
 * secondary teardown path so that the only dwg_free we do is on the
 * freshly-decoded Dwg_Data (we never drive the pre-R13/add_Document path
 * that owns the unrelated double-free).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* dwg_decode itself rejects < 58 bytes; keep room for a real header */
    if (size < 58)
        return 0;

    /* Only drive the DWG decoder; the reference harness gates on "AC". */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Same byte-to-API mapping as the reference harness: raw buffer in. */
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    /*
     * dwg_decode dispatches on the version magic:
     *   AC1012..AC1015 -> decode_R13_R2000  (the PoC anchor)
     *   AC1018         -> decode_R2004
     *   AC1021         -> decode_R2007      (H5 sibling route)
     * The fuzzer owns bytes 0..5, so its mutations of the PoC magic steer
     * which branch (and thus which read_*_section_header) is exercised,
     * all converging on dwg_decode_header_variables -> bit_read_B.
     */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return 0;
      }

    dwg_free (&dwg);
    return 0;
}