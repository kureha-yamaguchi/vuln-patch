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

/* H3: drive bytes into dwg_decode_header_variables via R2007 route and open
 * a NEW route through the public dwg_read_file / dwg_bmp entry points, which
 * no accepted harness calls. Keep the reference harness's PoC byte->API
 * mapping (raw data,size -> dwg_decode) so the recorded PoC still anchors. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects < 58 anyway */
        return 0;

    /* ---- Anchor: EXACT reference mapping for the recorded PoC ----
       The reference harness sets dat.chain = data, dat.size = size and calls
       dwg_decode when chain[0]=='A' && chain[1]=='C'. We preserve that so the
       seed PoC reaches decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B
       byte-for-byte. */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* exercise a public reader we otherwise never drive here */
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp (&dwg, &bmpsize);
          }
        dwg_free (&dwg);
      }

    /* ---- Explore: force the R2007 dialect so the SAME unbounded header-vars
       bit reads run on an attacker-sized R2007 section buffer (H3 route via
       read_2007_section_header), and open a NEW entry point: dwg_read_file. ---- */
    {
        /* Build an R2007 container: magic 'AC1021' followed by fuzz-owned
           header/page/section bytes. We splice the fuzz input after the magic
           so the library starts inside the R2007 branch (decode_R2007) and the
           fuzzer's mutations steer the section-map sizes/addresses. */
        size_t clen = size;
        unsigned char *copy = (unsigned char *)malloc (clen + 1);
        if (!copy)
            return 0;
        memcpy (copy, data, size);
        copy[clen] = '\0';
        /* overwrite the magic with the R2007 version code */
        memcpy (copy, "AC1021", 6);

        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = copy;
        dat2.size = clen;
        if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
          {
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp (&dwg2, &bmpsize);
          }
        dwg_free (&dwg2);
        free (copy);
    }

    /* ---- New route: dwg_read_file (uncovered public entry point).
       Write the raw fuzz bytes to a temp file and let the full file-reader
       path (which sets up its own Bit_Chain and dispatches to dwg_decode)
       exercise the same decode region from a different caller. ---- */
    {
        char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            ssize_t w = write (fd, data, size);
            close (fd);
            if (w == (ssize_t)size)
              {
                Dwg_Data dwg3;
                memset (&dwg3, 0, sizeof (dwg3));
                if (dwg_read_file (tmpl, &dwg3) < DWG_ERR_CRITICAL)
                  {
                    BITCODE_RL bmpsize = 0;
                    (void)dwg_bmp (&dwg3, &bmpsize);
                  }
                dwg_free (&dwg3);
              }
            unlink (tmpl);
          }
    }

    return 0;
}