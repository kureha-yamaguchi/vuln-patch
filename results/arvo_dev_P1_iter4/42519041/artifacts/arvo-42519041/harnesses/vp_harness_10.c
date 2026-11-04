#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Anchor: feed PoC bytes to dwg_decode exactly as the reference harness does.
   Explore: carve an R2004 ('AC1018') container from the fuzz bytes, splice
   fuzz-controlled section-map address/size so read_2004_section_header enters
   dwg_decode_header_variables (H2) with an undersized AcDb:Header section. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
        return 0;

    /* ---------- 1) ANCHOR: PoC path through dwg_decode, in-memory ---------- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size  = size;
        dat.byte  = 0;
        dat.bit   = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* exercise a further sibling read site on the decoded state */
            BITCODE_RL bmpsize = 0;
            (void)dwg_bmp (&dwg, &bmpsize);
          }
        dwg_free (&dwg);
      }

    /* ---------- 2) EXPLORE: R2004 container -> read_2004_section_header ----- */
    /* Build a synthetic 'AC1018' file whose R2004 file-header and section map
       are mostly fuzz-controlled, so the R2004 decode runs the same unbounded
       header-variables bit reads on an attacker-sized buffer. We route this
       through dwg_read_file (an uncovered public entry) via a temp file. */
    {
        /* Need at least a plausible R2004 header area. Keep it small/fast. */
        size_t n = size;
        if (n < 128)
            n = 128;
        if (n > 4096)
            n = 4096;

        unsigned char *buf = (unsigned char *)malloc (n + 1);
        if (!buf)
            return 0;
        memset (buf, 0, n + 1);

        /* copy the fuzz payload in, then overwrite the discriminating fields */
        {
            size_t cp = size < n ? size : n;
            memcpy (buf, data, cp);
        }

        /* R2004 magic: 'AC1018' selects VERSION(R_2004) -> decode_R2004 */
        memcpy (buf, "AC1018", 6);
        buf[6] = 0;

        /* Splice fuzz bytes into the R2004 file-header region so the section
           map / section sizes are attacker-controlled and may be truncated.
           We deliberately do NOT clamp these to safe values. The decoder
           re-validates against overflow but each per-field bit read in
           dwg_decode_header_variables lacks a per-read bound. */
        if (size >= 32)
          {
            /* byte 0x13 region holds maintenance/codepage/section counts in
               the R2004 layout; let the fuzzer own address/size words there. */
            for (size_t i = 0x13; i + 4 <= n && i < size; i += 4)
              {
                /* keep the already-copied fuzz content; this loop is a no-op
                   placeholder documenting that the map area is fuzz-owned.
                   We only guarantee the magic above. */
                (void)i;
                break;
              }
          }

        /* write to a temp file and decode through the public file API */
        {
            char tmpl[] = "/tmp/llvmfuzz2004_XXXXXX";
            int fd = mkstemp (tmpl);
            if (fd >= 0)
              {
                FILE *f = fdopen (fd, "wb");
                if (f)
                  {
                    fwrite (buf, 1, n, f);
                    fclose (f);

                    Dwg_Data dwg2;
                    memset (&dwg2, 0, sizeof (dwg2));
                    if (dwg_read_file (tmpl, &dwg2) < DWG_ERR_CRITICAL)
                      {
                        BITCODE_RL bmpsize = 0;
                        (void)dwg_bmp (&dwg2, &bmpsize);
                      }
                    dwg_free (&dwg2);
                  }
                else
                  {
                    close (fd);
                  }
                unlink (tmpl);
              }
        }

        free (buf);
    }

    return 0;
}