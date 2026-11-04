#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H4: read_2004_section_header
 * route: dwg_decode (AC1018) -> decode_R2004 -> read_2004_section_header
 *        -> dwg_decode_header_variables -> bit_read_* -> bit_read_B
 *
 * We keep the reference harness's byte-to-API mapping: the fuzz bytes become
 * the Bit_Chain chain passed straight to dwg_decode. The only difference is
 * that we splice the R2004 version magic (AC1018) into a working copy so that
 * dwg_decode takes the decode_R2004 branch, and we add a NEW route into the
 * region through the public dwg_read_file entry point (not called by any
 * accepted harness).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode requires >= 58 bytes */
        return 0;

    /* --------------------------------------------------------------------
     * Route A: in-memory dwg_decode with R2004 magic spliced in.
     * This is the direct anchor+variant path (decode_R2004 branch).
     * The fuzzer owns everything after the 6-byte magic: compressed bytes,
     * declared section sizes, page/section map, AcDb:Header length.
     * ------------------------------------------------------------------ */
    {
        unsigned char *buf = (unsigned char *)malloc (size);
        if (buf)
          {
            Dwg_Data dwg;
            Bit_Chain dat = { NULL, 0, 0, 0, 0 };

            memcpy (buf, data, size);
            /* Force the R2004 dialect so dwg_decode -> decode_R2004 ->
             * read_2004_section_header -> dwg_decode_header_variables.
             * AC1018 == R_2004. */
            memcpy (buf, "AC1018", 6);

            memset (&dwg, 0, sizeof (dwg));
            dat.chain = buf;
            dat.size = size;
            dat.byte = 0;
            dat.bit = 0;

            if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
              {
                (void)dwg_decode (&dat, &dwg);
              }
            dwg_free (&dwg);
            free (buf);
          }
    }

    /* --------------------------------------------------------------------
     * Route B: drive the SAME bytes, unmodified, through dwg_decode exactly
     * as the reference harness does. This preserves the recorded PoC's
     * byte-to-API mapping so the seeded PoC still reaches its site, while
     * mutations explore the plain R13-R2000 layout as well.
     * ------------------------------------------------------------------ */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
          {
            (void)dwg_decode (&dat, &dwg);
          }
        dwg_free (&dwg);
    }

    /* --------------------------------------------------------------------
     * Route C (NEW entry point): dwg_read_file. This public API is not
     * called by any accepted harness. It opens a different route into the
     * same region (dwg_read_file -> dwg_decode -> decode_R2004/R13_R2000),
     * exercising the file-loading path and its own chain setup. We write the
     * R2004-magic'd bytes to a temp file so the fuzzer starts inside the
     * R2004 dialect through this alternate door. Keep it cheap: small files
     * only, so executions-per-second stays high.
     * ------------------------------------------------------------------ */
    if (size <= 4096)
      {
        char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            unsigned char *buf = (unsigned char *)malloc (size);
            if (buf)
              {
                ssize_t w;
                memcpy (buf, data, size);
                /* R2004 dialect to reach read_2004_section_header */
                memcpy (buf, "AC1018", 6);
                w = write (fd, buf, size);
                (void)w;
                free (buf);
              }
            close (fd);

            {
                Dwg_Data dwg;
                memset (&dwg, 0, sizeof (dwg));
                (void)dwg_read_file (tmpl, &dwg);
                dwg_free (&dwg);
            }
            unlink (tmpl);
          }
      }

    return 0;
}