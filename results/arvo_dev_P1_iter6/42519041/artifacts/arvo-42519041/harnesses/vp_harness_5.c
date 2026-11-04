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

/* H3: exercise the R2007 (AC1021) route through dwg_decode as well, and
 * open a new public route via dwg_read_file. The primary anchor keeps the
 * reference harness byte-to-API mapping: raw (data,size) -> dwg_decode. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- ANCHOR: feed PoC bytes to dwg_decode EXACTLY as the reference
       harness does. Same construction, no prefix, no re-encoding. ---- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        dat.chain = (unsigned char *)data;
        dat.size = size;
        memset (&dwg, 0, sizeof (dwg));

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            /* fall through to exploration below */
          }
        else
          {
            dwg_free (&dwg);
          }
      }

    /* ---- EXPLORE H3: build an R2007 (AC1021) container around the fuzz
       bytes and drive it through a DIFFERENT public entry point,
       dwg_read_file, which no accepted harness calls. This reaches
       decode_R2007 -> read_2007_section_header ->
       dwg_decode_header_variables -> bit_read_B along a route the
       R13 fix may not have hardened. ---- */
    {
        /* Need enough bytes to build a meaningful R2007 header. */
        if (size < 16)
            return 0;

        /* Compose: fixed AC1021 magic, then splice the fuzz bytes into
           the fields that drive the r2007 section stream. The library
           itself owns parsing of sizes/addresses; we just make the
           version branch go to R2007 and let the fuzzer control the
           rest of the bytes. */
        size_t blen = size + 128;
        unsigned char *buf = (unsigned char *)malloc (blen);
        if (!buf)
            return 0;
        memset (buf, 0, blen);

        /* Fixed R2007 magic 'AC1021' selects decode_R2007 in dwg_decode. */
        memcpy (buf, "AC1021", 6);

        /* Copy the fuzz payload after the 6-byte magic so the fuzzer owns
           everything the r2007 decoder reads (file header, section map,
           page map, compressed stream, header variables stream). We keep
           the magic constant so the branch is deterministic, and give
           libFuzzer the full range of every following field. */
        memcpy (buf + 6, data, size);

        /* Write buf to a temp file and drive it through dwg_read_file,
           a public entry point not used by any accepted harness. This
           opens the dwg_read_file -> dwg_decode -> decode_R2007 route. */
        char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            FILE *f = fdopen (fd, "wb");
            if (f)
              {
                fwrite (buf, 1, blen, f);
                fclose (f);

                Dwg_Data dwg2;
                memset (&dwg2, 0, sizeof (dwg2));
                /* dwg_read_file internally maps the file into a Bit_Chain
                   and calls dwg_decode, selecting the R2007 path. */
                (void)dwg_read_file (tmpl, &dwg2);
                dwg_free (&dwg2);
              }
            else
              {
                close (fd);
              }
            unlink (tmpl);
          }

        /* Also drive the same composed R2007 buffer straight through
           dwg_decode in-memory, to reach decode_R2007 without the file
           layer, exercising read_2007_section_header directly. */
        {
            Dwg_Data dwg3;
            Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
            dat3.chain = buf;
            dat3.size = blen;
            memset (&dwg3, 0, sizeof (dwg3));
            (void)dwg_decode (&dat3, &dwg3);
            dwg_free (&dwg3);
        }

        free (buf);
    }

    return 0;
}