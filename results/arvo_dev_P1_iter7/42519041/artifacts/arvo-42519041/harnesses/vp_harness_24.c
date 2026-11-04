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

/* H1: drive the same header-variable bit readers through the R2004/R2010+
 * section-paged path (read_2004_section_header -> dwg_decode_header_variables
 * -> bit_read_B/bit_read_BS) in addition to the anchored R13-R2000 path.
 *
 * ANCHOR: feed (data,size) to dwg_decode exactly as the reference harness does,
 * so the recorded AC1015 PoC still reaches decode_R13_R2000 and crashes.
 *
 * EXPLORE: additionally route the same bytes through dwg_read_file (a public
 * entry point this set does not yet drive into this region) after splicing an
 * AC1018 (R2004) magic so the decoder selects decode_R2004 and lands in
 * read_2004_section_header. Mutations of the PoC then explore the R2004
 * section-page map / compressed AcDb:Header path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)
        return 0;

    /* --- ANCHOR: exact reference byte-to-API mapping for dwg_decode --- */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        /* This reproduces the PoC crash on the vulnerable build via
         * decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B. */
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* no-op on success; just free */
          }
        dwg_free (&dwg);
      }

    /* --- EXPLORE: R2004 route via the public file API --- */
    /* Build a variant buffer: force the AC1018 magic so dwg_decode (reached
     * through dwg_read_file) takes decode_R2004 -> read_2004_section_header,
     * while the rest of the bytes (the R2004 file header, the encrypted
     * section page map, the section info naming AcDb:Header, and the
     * LZ77-compressed payload with its decompressed-size fields) are owned by
     * the fuzzer. This drives the SAME per-bit header-variable readers over a
     * heap buffer sized by the decompressor instead of the input file. */
    {
        unsigned char *buf = (unsigned char *)malloc (size + 1);
        if (!buf)
            return 0;
        memcpy (buf, data, size);
        buf[size] = '\0';

        /* Splice the R2004 version magic. Keep the "AC10" prefix shape of the
         * header so dwg_version_hdr_type recognizes it, but select R2004. */
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '1';
        buf[5] = '8';

        /* dwg_read_file takes a filename; write the variant to a temp file and
         * let the full file-decode pipeline run. This is a public entry point
         * not driven into this region by other harnesses. */
        char tmp[] = "/tmp/llvmfuzz_h1_XXXXXX";
        int fd = mkstemp (tmp);
        if (fd >= 0)
          {
            ssize_t off = 0;
            size_t rem = size;
            const unsigned char *p = buf;
            while (rem > 0)
              {
                ssize_t w = write (fd, p + off, rem);
                if (w <= 0)
                    break;
                off += w;
                rem -= (size_t)w;
              }
            close (fd);

            if (rem == 0)
              {
                Dwg_Data dwg2;
                memset (&dwg2, 0, sizeof (dwg2));
                /* dwg_read_file -> ... -> dwg_decode -> decode_R2004 ->
                 * read_2004_section_header -> dwg_decode_header_variables. */
                (void)dwg_read_file (tmp, &dwg2);
                dwg_free (&dwg2);
              }
            unlink (tmp);
          }

        free (buf);
    }

    /* --- EXPLORE 2: also drive the AC1018 variant directly via dwg_decode in
     * memory, so mutations that fix up the R2004 section map reach the same
     * read_2004_section_header path without temp-file overhead. --- */
    {
        unsigned char *buf2 = (unsigned char *)malloc (size + 1);
        if (!buf2)
            return 0;
        memcpy (buf2, data, size);
        buf2[size] = '\0';
        buf2[0] = 'A';
        buf2[1] = 'C';
        buf2[2] = '1';
        buf2[3] = '0';
        buf2[4] = '2';
        /* AC1024 (R2010) selects the SINCE(R_2010) -> decode_R2004 branch,
         * a second dialect that funnels into read_2004_section_header. Let one
         * low fuzz byte pick between the R2004/R2010/R2013 variants. */
        buf2[5] = (data[6] & 1) ? '4' : '7';  /* AC1024 or AC1027 */

        {
            Dwg_Data dwg3;
            Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
            memset (&dwg3, 0, sizeof (dwg3));
            dat3.chain = buf2;
            dat3.size = size;
            (void)dwg_decode (&dat3, &dwg3);
            dwg_free (&dwg3);
        }

        free (buf2);
    }

    return 0;
}