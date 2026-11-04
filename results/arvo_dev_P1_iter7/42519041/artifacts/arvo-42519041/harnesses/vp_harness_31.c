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

/* H2: reach read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 * along the R2007 (AC1021) route, which the R13-R2000 anchor never touches.
 *
 * Route: dwg_decode -> decode_R2007 -> read_r2007_meta_data
 *        -> read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 *
 * The container is built in the harness: we force the "AC1021" magic so
 * dwg_decode dispatches to the R2007 branch (VERSION (R_2007)), then splice the
 * fuzz bytes into the rest of the file so the fuzzer owns the RS/compressed
 * header-section content and its size fields. The PoC byte stream is still fed
 * to dwg_decode as a Bit_Chain exactly like the reference harness; we only
 * rewrite the 6-byte version magic to steer dialect selection.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    if (!initialized)
      {
        /* keep per-input work minimal; nothing global needed to init */
        initialized = 1;
      }

    /* dwg_decode requires at least 58 bytes; bail early otherwise so we never
     * drive a malformed tiny buffer down an unrelated path. */
    if (size < 58)
        return 0;

    /* Build the R2007 container in-harness. Copy the fuzz bytes and overwrite
     * the first 6 bytes with the AC1021 version magic so dwg_decode takes the
     * VERSION (R_2007) branch -> decode_R2007 -> read_2007_section_header.
     *
     * We deliberately do NOT clamp the size/address fields the fuzzer controls:
     * the R2007 section map, page map and decompressed AcDb:Header buffer sizes
     * all come straight from the mutated payload, so the per-bit readers behind
     * CHK_OVERFLOW can run the cursor one past the heap buffer end (H2).
     *
     * Using AC1021 also steers us clear of the pre-R13 (AC1009 and below)
     * decode/free path whose double-free is an unrelated cleanup bug. */
    buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* AC1021 == R_2007 version magic */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset (&dwg, 0, sizeof (dwg));

    /* Same byte-to-API mapping as the reference harness: hand the whole buffer
     * to dwg_decode. The only difference is the forced R2007 dialect, which
     * routes the identical header-var bit-reader overread through
     * read_2007_section_header instead of decode_R13_R2000. */
    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* If decode somehow succeeded, exercise the R2007-decoded header variables
     * a little further via a public accessor that does not re-enter the
     * free/encode machinery, keeping teardown single-shot. */
    {
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
    }

    dwg_free (&dwg);
    free (buf);
    return 0;
}