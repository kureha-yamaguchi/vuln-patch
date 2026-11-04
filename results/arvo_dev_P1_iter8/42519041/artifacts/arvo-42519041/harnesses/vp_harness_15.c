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
 * H5: read_2007_section_header route.
 *
 * Route: dwg_decode (AC1021 / R2007) -> decode_R2007
 *        -> read_2007_section_header -> dwg_decode_header_variables
 *        -> bit_read_B  (over-read past end of a short decoded Header section)
 *
 * Anchor: keep the reference harness's byte-to-API mapping exactly --
 * the raw (data,size) buffer is handed to dwg_decode via a Bit_Chain,
 * with no prefix consumed and no re-encoding. The recorded PoC therefore
 * still drives the same decode path (its magic AC1015 -> R13-R2000 branch
 * reaching bit_read_B).
 *
 * Exploration: when the fuzzer mutates the version magic to AC1021 the
 * same buffer is routed through decode_R2007 -> read_2007_section_header,
 * a DIFFERENT entry into dwg_decode_header_variables that the R13-R2000
 * fix did not touch. We splice in the R2007 magic ourselves on a copy so
 * the fuzzer starts inside the right dialect without having to discover it.
 *
 * We explicitly AVOID the pre-R13 (R11) teardown path: that subsystem has
 * an unrelated double-free in dwg_free_preR13_header_vars. We only ever
 * feed buffers whose magic selects R_13 or newer, so decode_preR13 is
 * never entered, and we gate dwg_free the same way.
 */

/* Is this magic a pre-R13 version we must avoid (double-free teardown bug)? */
static int is_preR13_magic(const unsigned char *m)
{
    /* Known R13+ magics all begin "AC10" and up. Pre-R13 uses lower codes
       like "AC1.", "AC2.", "MC0.", etc. Only allow the R13..R2010 band. */
    static const char *ok[] = {
        "AC1012", /* R13 */
        "AC1014", /* R14 */
        "AC1015", /* R2000 */
        "AC1018", /* R2004 */
        "AC1021", /* R2007 */
        "AC1024", /* R2010 */
        "AC1027", /* R2013 */
        "AC1032", /* R2018 */
    };
    for (size_t i = 0; i < sizeof(ok)/sizeof(ok[0]); i++)
      if (memcmp(m, ok[i], 6) == 0)
        return 0;
    return 1;
}

static void run_decode(const unsigned char *buf, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 58)
      return;
    /* refuse pre-R13 magics to steer away from the unrelated R11 teardown bug */
    if (is_preR13_magic(buf))
      return;
    if (!(buf[0] == 'A' && buf[1] == 'C'))
      return;

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = (unsigned char *)buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free(&dwg);
        return;
      }

    dwg_free(&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)
      return 0;

    /* ----- Anchor pass: feed the PoC bytes to dwg_decode exactly like the
       reference harness (no prefix, no re-encoding). This reaches the known
       bit_read_B over-read on the R13-R2000 path when magic is AC1015. ----- */
    run_decode(data, size);

    /* ----- Exploration pass for H5: splice the R2007 magic AC1021 over a
       COPY of the same bytes so the fuzzer starts inside the R2007 dialect,
       driving decode_R2007 -> read_2007_section_header ->
       dwg_decode_header_variables -> bit_read_B. The remaining bytes (the
       meta/pages map, section sizes, encoded Header section) are owned by
       the fuzzer: an undersized decoded Header section over-reads. ----- */
    {
        unsigned char *copy = (unsigned char *)malloc(size);
        if (copy)
          {
            memcpy(copy, data, size);
            /* Force R2007 magic. Keep the byte-6 class/maint fields as-is so
               the rest of the original PoC structure is preserved. */
            memcpy(copy, "AC1021", 6);
            run_decode(copy, size);
            free(copy);
          }
    }

    return 0;
}