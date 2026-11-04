#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Drive H4: bit_read_3B via R2010+ (AC1024/AC1027) object decode path.
 *
 * Anchor: feed the raw (data,size) to dwg_decode the same way the reference
 * harness does, so the recorded R2000 PoC still reaches bit_read_B through
 * decode_R13_R2000 -> dwg_decode_header_variables.
 *
 * Explore: build a second buffer whose version magic is forced to an R2010+
 * code (AC1024/AC1027). dwg_decode then dispatches to decode_R2004, which
 * decodes paged objects -> dwg_decode_add_object -> entity specs using
 * bit_read_3B -> bit_read_B. We feed that through dwg_read_file, a public
 * entry point not used by the accepted harnesses, so a new route is opened.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 bytes anyway */
        return 0;

    /* -------- Anchor: exact reference mapping -------- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* resolved: nothing extra to do here, just clean up */
          }
        dwg_free (&dwg);
      }

    /* -------- Explore: force R2010+ dialect, new route via dwg_read_file -------- */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (!copy)
            return 0;
        memcpy (copy, data, size);

        /* Carve a selector byte from the fuzz input to pick the R2010+ variant.
         * Give libFuzzer the full range; both reach decode_R2004 for SINCE(R_2010). */
        const char *magics[] = { "AC1024", "AC1027", "AC1032" };
        unsigned sel = data[size - 1] % 3;
        memcpy (copy, magics[sel], 6); /* overwrite the 6-byte version magic */

        /* dwg_read_file wants a path; use an in-tmpfs file, written once. */
        char path[] = "/tmp/llvmfuzz_h4_XXXXXX";
        int fd = mkstemp (path);
        if (fd >= 0)
          {
            ssize_t w = write (fd, copy, size);
            close (fd);
            if (w == (ssize_t)size)
              {
                Dwg_Data dwg2;
                memset (&dwg2, 0, sizeof (dwg2));
                /* dwg_read_file -> dwg_decode -> decode_R2004 (R2010+)
                 *   -> object map -> dwg_decode_add_object
                 *   -> entity 3B field -> bit_read_3B -> bit_read_B */
                (void)dwg_read_file (path, &dwg2);
                dwg_free (&dwg2);
              }
            unlink (path);
          }
        free (copy);
    }

    /* -------- Explore 2: direct in-memory R2010+ decode path -------- */
    {
        unsigned char *copy2 = (unsigned char *)malloc (size);
        if (!copy2)
            return 0;
        memcpy (copy2, data, size);
        /* Different selection so the two explore paths cover different branches. */
        unsigned sel2 = (size >= 2) ? (data[0] ^ data[1]) % 2 : 0;
        memcpy (copy2, sel2 ? "AC1027" : "AC1024", 6);

        Dwg_Data dwg3;
        Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };
        memset (&dwg3, 0, sizeof (dwg3));
        dat3.chain = copy2;
        dat3.size = size;
        (void)dwg_decode (&dat3, &dwg3);
        dwg_free (&dwg3);
        free (copy2);
    }

    return 0;
}