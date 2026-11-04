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

/* New route into the crash region:
 * dwg_read_file() -> dwg_decode() -> decode_R13_R2000()
 *   -> dwg_decode_header_variables() -> bit_read_B()
 *
 * The accepted harnesses feed the buffer straight into dwg_decode().
 * dwg_read_file() reaches the same region through the file-loading entry
 * point (stat/open/read of a real on-disk file), which exercises the
 * dat.size / dat.chain setup inside dwg.c that the buffer path skips.
 *
 * Plus a determinism oracle: decoding identical bytes twice must yield
 * the same detected header version.  Any correct decoder is deterministic
 * on identical input; a divergence signals state leakage across decodes.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails if size < 58; keep the floor so we reach the region. */
  if (size < 58)
    return 0;

  /* Keep the PoC bytes-to-API mapping intact: the file content IS the raw
     fuzz input, byte for byte, no prefix, no re-encoding. */
  char tmpl[] = "/tmp/llvmfuzz_dwgread_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  {
    size_t off = 0;
    while (off < size)
      {
        ssize_t w = write (fd, data + off, size - off);
        if (w <= 0)
          {
            close (fd);
            unlink (tmpl);
            return 0;
          }
        off += (size_t)w;
      }
  }
  close (fd);

  /* Route A: the file-loading public entry point. */
  Dwg_Data dwg1;
  memset (&dwg1, 0, sizeof (dwg1));
  int err1 = dwg_read_file (tmpl, &dwg1);
  Dwg_Version_Type ver1 = dwg1.header.from_version;

  unlink (tmpl);

  if (err1 >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg1);
      return 0;
    }

  /* Route B companion: decode the SAME bytes a second time through the
     buffer entry point, into a fresh Dwg_Data, so we can compare the two
     independent decodes of identical input. */
  Dwg_Data dwg2;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg2, 0, sizeof (dwg2));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int err2 = dwg_decode (&dat, &dwg2);
  Dwg_Version_Type ver2 = dwg2.header.from_version;

  if (err2 < DWG_ERR_CRITICAL)
    {
      /* Determinism oracle: identical input must detect the same version.
         Guard: only compare when both decodes succeeded (non-critical). */
      if (ver1 != ver2)
        {
          fprintf (stderr,
                   "[oracle:decode-determinism] version mismatch across "
                   "identical decodes: file=%d buffer=%d\n",
                   (int)ver1, (int)ver2);
          abort ();
        }

      /* A second oracle on the same successful decode: numsections is
         bounded by decode_R13_R2000 to [3,10] once a section array is
         allocated; if a section array exists it must obey that bound. */
      if (dwg2.header.section != NULL
          && (dwg2.header.numsections < 3 || dwg2.header.numsections > 10))
        {
          fprintf (stderr,
                   "[oracle:numsections-bound] allocated section[] with "
                   "out-of-range numsections=%u\n",
                   (unsigned)dwg2.header.numsections);
          abort ();
        }
    }

  dwg_free (&dwg1);
  dwg_free (&dwg2);
  return 0;
}