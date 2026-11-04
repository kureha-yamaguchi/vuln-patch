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

/* H3: obj_string_stream in the R2007 object decode path.
 *
 * Route: dwg_decode -> decode_R2007 -> object decode -> obj_string_stream
 *        -> bit_read_B
 *
 * Unlike the accepted AC1015 harnesses, we force the R2007 (AC1021) dialect so
 * dwg_decode dispatches to decode_R2007 and the R2007-only header/object string
 * stream readers run.  obj_string_stream positions str at obj->bitsize-1 and
 * reads a bit there; bitsize is file-controlled, so by letting the fuzzer drive
 * the R2007 container fields we exercise that unchecked end-of-stream read on a
 * heap buffer sized by the decompressor, not by the input file.
 *
 * We do NOT drive dwg_read_file / pre-R13 / teardown-heavy paths that produce
 * the unrelated free_preR13_object UAF: the forced AC1021 magic keeps the
 * dispatcher inside the R2007 region, and we only call dwg_decode + dwg_free.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails out below 58 bytes; need room for a container. */
    if (size < 128)
        return 0;

    /* Build an in-memory buffer whose first bytes force the R2007 (AC1021)
     * dialect, then splice the fuzz payload after the version magic so the
     * fuzzer controls the section-page / object fields that reach
     * obj_string_stream.  We must not assume `data` is NUL-terminated and must
     * not mutate the caller's buffer, so copy into our own. */
    size_t buf_size = size;
    unsigned char *buf = (unsigned char *)malloc(buf_size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[buf_size] = '\0';

    /* Force the version magic to AC1021 (R2007). This is the one field that
     * selects decode_R2007 and thus the R2007 object string-stream code path.
     * Everything after the magic is left as fuzz-controlled bytes so the
     * fuzzer carves the section locator / page / object bitsize fields itself
     * (do not clamp them to "safe" values). */
    if (buf_size >= 6)
    {
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '2';
        buf[5] = '1';
    }

    Dwg_Data dwg;
    Bit_Chain dat;
    memset(&dwg, 0, sizeof(dwg));
    memset(&dat, 0, sizeof(dat));

    dat.chain = buf;
    dat.size  = buf_size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Same bytes-to-API mapping as the reference harness: hand the whole
     * buffer to dwg_decode. The forced AC1021 magic sends it down
     * decode_R2007, where read_2007_section_header and the R2007 object
     * decoder call obj_string_stream -> bit_read_B. */
    if (dwg_decode(&dat, &dwg) < DWG_ERR_CRITICAL)
    {
        /* Decode succeeded (or non-critical): the R2007 object stream was
         * walked. Nothing else to drive on the fixed build. */
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}