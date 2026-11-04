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

/* Drive the R2004 (AC1018) section-paged route into
 * read_2004_section_header -> dwg_decode_header_variables -> bit_read_B.
 * This is H1: the same end-of-buffer unchecked bit reads, but on a heap
 * buffer sized by the decompressor / section page header rather than the
 * input file. We anchor the recorded PoC (an AC-prefixed buffer passed
 * verbatim to dwg_decode exactly as the reference harness does), and for
 * non-AC inputs we synthesize an AC1018 container so mutations explore the
 * R2004 dialect directly.
 */

/* The R2004 file header is XOR-scrambled with this magic sequence
 * (see decode.c decrypt). We only need to emit a plausible 0x80-byte
 * header so the library takes the R2004 branch and attempts to parse the
 * section page map / section info -> AcDb:Header decode. The fuzzer owns
 * the compressed payload and the decompressed-size fields spliced in. */

static int tried_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 16)
        return 0;

    if (!tried_init)
        tried_init = 1;

    /* Anchor: if input already looks like a DWG (AC...), feed it verbatim
     * to dwg_decode exactly as the reference harness does. This preserves
     * the PoC byte-to-API mapping so the seed still reaches the region.
     * But steer away from the pre-R13 double-free teardown path: only let
     * R13+ magics through verbatim; rewrite pre-R13 magics to AC1018. */
    if (data[0] == 'A' && data[1] == 'C')
      {
        /* Check the 6-char version code. Pre-R13 codes (e.g. AC1.50,
         * AC2.10, AC1002, AC1004, AC1006, AC1009, MC0.0) go into
         * decode_preR13 which has the unrelated R11 teardown double-free.
         * Keep R13..R2007+ (AC1012, AC1014, AC1015, AC1018, AC1021,
         * AC1024, AC1027, ...) which route into the bit_read_B region. */
        char magic[7];
        memcpy (magic, data, 6);
        magic[6] = '\0';

        /* Determine version type via the public helper (a project function
         * not yet exercised by this set). */
        Dwg_Version_Type v = dwg_version_hdr_type (magic);
        (void) dwg_version_type (v); /* exercise this uncovered entry */

        if (v < R_13)
          {
            /* Would hit the pre-R13 cleanup bug; skip this input entirely
             * so our crashes come from the intended region, not teardown. */
            return 0;
          }

        /* Verbatim pass-through: exactly the reference harness mapping. */
        dat.chain = (unsigned char *) data;
        dat.size = size;
        memset (&dwg, 0, sizeof (dwg));

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
        dwg_free (&dwg);
        return 0;
      }

    /* Exploration route: synthesize an AC1018 (R2004) container so the
     * fuzzer starts inside the paged-section dialect and drives
     * read_2004_section_header -> dwg_decode_header_variables. We give the
     * fuzzer the whole range of the controlling fields (decompressed sizes,
     * section page data) so it can land the header-vars cursor one past the
     * decompressed AcDb:Header buffer end. */

    /* Build a buffer: fixed AC1018 magic + remainder = fuzz-owned bytes
     * covering the R2004 encrypted file header, section page map, section
     * info and compressed payload. We do NOT clamp any of them. */
    size_t buflen = size + 128;
    unsigned char *buf = (unsigned char *) malloc (buflen);
    if (!buf)
        return 0;
    memset (buf, 0, buflen);

    /* 6-byte version code for R2004 section-paged files. */
    memcpy (buf, "AC1018", 6);
    buf[6] = 0x00;
    buf[7] = 0x00;

    /* bytes 7..0x15 : header.spec fields (maintenance, codepage, etc.)
     * Splice fuzz bytes directly so the fuzzer owns them. The R2004 header
     * decode reads a 0x80-byte encrypted file header around offset 0x80. */

    /* Copy as much fuzz data as possible starting right after the magic,
     * so the fuzzer controls every downstream field (section counts,
     * addresses, sizes, decompressed sizes, compressed payload). */
    {
        size_t avail = buflen - 8;
        size_t cpy = size < avail ? size : avail;
        memcpy (buf + 8, data, cpy);
    }

    dat.chain = buf;
    dat.size = buflen;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    dwg_free (&dwg);
    free (buf);
    return 0;
}