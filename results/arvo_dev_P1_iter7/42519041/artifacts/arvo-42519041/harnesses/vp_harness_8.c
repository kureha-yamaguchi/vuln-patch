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
 * H3: obj_string_stream — R2007+ objects with a separate string stream.
 *
 * Route: dwg_decode -> decode_R2007 / decode_R2004 (SINCE R_2010) ->
 *        object decode -> obj_string_stream -> bit_read_B
 *
 * Anchor: keep the reference harness byte-to-API mapping exactly — pass
 * (data, size) straight into a Bit_Chain and call dwg_decode. The recorded
 * PoC (AC1015) still drives the R13-R2000 decoder as before.
 *
 * Explore: when the fuzzer mutates the version magic to an R2007 / R2010+
 * dialect (AC1021 / AC1024 / AC1027), dwg_decode dispatches to decode_R2007
 * or decode_R2004, which decode objects whose bitsize-driven string stream
 * is positioned by obj_string_stream. That path is never taken by the
 * accepted R13-R2000 harness, so this opens a new route into bit_read_B
 * along the separate-string-stream branch.
 *
 * We splice version-magic candidates derived from the fuzz bytes so the
 * fuzzer can start inside the right dialect without having to rediscover it,
 * while still decoding the raw (data,size) first so the anchored PoC runs
 * unchanged.
 */

static const char *const magics[] = {
  "AC1021", /* R2007 -> decode_R2007 -> read_2007_section_header */
  "AC1024", /* R2010 -> decode_R2004 (SINCE R_2010)             */
  "AC1027", /* R2013 -> decode_R2004 (SINCE R_2010)             */
};

static void run_decode (const unsigned char *buf, size_t n)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (n < 58)
        return;
    /* must look like a DWG for the reference-harness mapping */
    if (!(buf[0] == 'A' && buf[1] == 'C'))
        return;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)buf;
    dat.size = n;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return;
      }
    dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)
        return 0;

    /*
     * 1) ANCHOR: feed the raw bytes exactly as the reference harness does.
     *    This preserves the recorded PoC's byte-to-API mapping (AC1015 ->
     *    decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B).
     */
    run_decode (data, size);

    /*
     * 2) EXPLORE: steer the same bytes into the R2007 / R2010+ decoders,
     *    which reach obj_string_stream (H3). We make a mutable copy and
     *    overwrite the 6-byte version magic so the dispatcher takes a
     *    different branch than the anchor. The object-map bitsize/MS-size
     *    fields remain fuzzer-controlled further in the buffer.
     *
     *    Which magic to try is carved from the first payload byte so the
     *    fuzzer can drive each dialect independently; we keep this cheap by
     *    only running one re-dialected copy per input.
     */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (copy)
          {
            size_t sel = (size_t)data[6] % (sizeof (magics) / sizeof (magics[0]));
            memcpy (copy, data, size);
            /* splice the version magic that selects the R2007+ branches */
            memcpy (copy, magics[sel], 6);
            run_decode (copy, size);
            free (copy);
          }
    }

    return 0;
}