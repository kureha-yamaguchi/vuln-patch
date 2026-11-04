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

/* Keep the reference harness's byte-to-API mapping for the PoC:
   dat.chain = data; dat.size = size; dwg_decode(&dat, &dwg).
   Then EXPLORE the R2004 route (decode_R2004 -> read_2004_section_header)
   by forcing the AC1018 version magic, and open a NEW ROUTE via the
   public file entry point dwg_read_file. */

static int write_tmp (const char *path, const uint8_t *buf, size_t n)
{
  FILE *f = fopen (path, "wb");
  if (!f)
    return -1;
  if (n)
    (void)!fwrite (buf, 1, n, f);
  fclose (f);
  return 0;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) // dwg_decode rejects anything smaller
    return 0;

  /* ----- 1) Direct in-memory anchor (same mapping as reference) ----- */
  /* This preserves the recorded PoC: if the first bytes already say
     AC1015 the PoC reaches the original crash site unchanged. The
     fuzzer's mutations of the leading magic let it slide between the
     R13-R2000 and R2004 branches of dwg_decode. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* exercise a region reader on the decoded state, harmlessly */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
      }
    dwg_free (&dwg);
  }

  /* ----- 2) R2004 variant: force AC1018 magic, splice fuzz tail ----- */
  /* decode_R2004 -> read_2004_section_header -> dwg_decode_header_variables.
     The fuzzer owns the section/page map bytes and declared sizes; we only
     pin the version magic so execution starts inside the R2004 dialect
     instead of having to discover it. We do NOT clamp the controlling
     size/address fields - they come straight from the fuzz bytes. */
  {
    unsigned char *buf = (unsigned char *)malloc (size);
    if (buf)
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memcpy (buf, data, size);
        /* AC1018 == R_2004 */
        memcpy (buf, "AC1018", 6);
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = buf;
        dat.size = size;
        (void)dwg_decode (&dat, &dwg);
        dwg_free (&dwg);
        free (buf);
      }
  }

  /* ----- 3) NEW ROUTE: public file entry point dwg_read_file ----- */
  /* dwg_read_file -> (reads file) -> dwg_decode -> decode_R2004/R13_R2000.
     This is a project entry point none of the accepted harnesses call.
     Feed the AC1018-forced variant through it so the fuzzer explores the
     file-backed path (its own size/alloc assumptions) on the fixed build. */
  {
    char tmpl[] = "/tmp/llvmfuzz2004_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd >= 0)
      {
        unsigned char *buf = (unsigned char *)malloc (size);
        close (fd);
        if (buf)
          {
            memcpy (buf, data, size);
            memcpy (buf, "AC1018", 6);
            if (write_tmp (tmpl, buf, size) == 0)
              {
                Dwg_Data dwg;
                memset (&dwg, 0, sizeof (dwg));
                (void)dwg_read_file (tmpl, &dwg);
                dwg_free (&dwg);
              }
            free (buf);
          }
        unlink (tmpl);
      }
  }

  return 0;
}