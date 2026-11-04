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

/* H4: obj_string_stream (R2007 object/string stream).
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference harness does
 * for a DWG whose first bytes are 'A','C'. This preserves the recorded PoC's
 * byte->API mapping so the seed still drives decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B.
 *
 * New route: drive a COPY of the same bytes (with the R2007 'AC1021' magic
 * spliced in) through dwg_read_file -> dwg_decode -> decode_R2007 ->
 * read_2007_section_header / obj_string_stream, a public entry point that no
 * accepted harness calls. This opens the R2007 container route into the same
 * region where obj_string_stream computes str->byte from obj->bitsize.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 bytes anyway */
        return 0;

    /* ---- Anchor: in-memory decode, identical byte->API mapping ---- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* explore a little deeper on a successfully decoded doc */
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp (&dwg, &bmpsize);
          }
        dwg_free (&dwg);
      }

    /* ---- New route: dwg_read_file into the R2007 container branch ---- */
    {
        /* Build an AC1021 (R2007) flavored copy so dwg_decode takes the
         * decode_R2007 path, reaching read_2007_section_header /
         * obj_string_stream. The fuzzer owns everything after the magic,
         * including the object bitsize fields that drive str->byte. */
        size_t n = size;
        unsigned char *copy = (unsigned char *)malloc (n + 1);
        if (!copy)
            return 0;
        memcpy (copy, data, n);
        copy[n] = '\0';

        /* Splice the R2007 version magic. The rest (numsections, section
         * addresses/sizes, object bitsize) is left fuzzer-controlled so a
         * crafted bitsize can land str->byte at/past the buffer end. */
        if (n >= 6)
          {
            copy[0] = 'A'; copy[1] = 'C';
            copy[2] = '1'; copy[3] = '0';
            copy[4] = '2'; copy[5] = '1';
          }

        char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            ssize_t w = write (fd, copy, n);
            close (fd);
            if (w == (ssize_t)n)
              {
                Dwg_Data dwg2;
                memset (&dwg2, 0, sizeof (dwg2));
                if (dwg_read_file (tmpl, &dwg2) < DWG_ERR_CRITICAL)
                  {
                    BITCODE_RL bmpsize = 0;
                    (void)dwg_bmp (&dwg2, &bmpsize);
                  }
                dwg_free (&dwg2);
              }
            unlink (tmpl);
          }
        free (copy);
    }

    return 0;
}