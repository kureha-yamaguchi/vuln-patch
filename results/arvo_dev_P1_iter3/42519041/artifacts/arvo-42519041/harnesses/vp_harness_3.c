#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* H3 route: dwg_read_file -> dwg_decode -> decode_R2007 -> read_r2007_meta_data
 * -> read_2007_section_header -> dwg_decode_header_variables.
 * The same fuzz bytes are re-stamped with the R2007 magic and written to a
 * file of fuzzer-controlled (truncated) length, so the R2007 header section
 * chain can run off the end of the file buffer. */
static void
run_r2007_file_variant (const unsigned char *data, size_t size)
{
  static char path[256];
  unsigned char *buf;
  size_t trunc, vlen;
  FILE *fp;
  Dwg_Data dwg;

  /* Carve the truncation amount from the last byte: full range 0..255. */
  trunc = data[size - 1];
  if (trunc >= size)
    return;
  vlen = size - trunc;
  if (vlen < 58)
    return;

  buf = (unsigned char *)malloc (vlen);
  if (!buf)
    return;
  memcpy (buf, data, vlen);
  /* force R2007 so decode_R2007 / read_2007_section_header is selected */
  memcpy (buf, "AC1021", 6);

  snprintf (path, sizeof (path) - 1, "/tmp/llvmfuzz_r2007_%d.dwg",
            (int)getpid ());
  path[sizeof (path) - 1] = '\0';
  fp = fopen (path, "wb");
  if (!fp)
    {
      free (buf);
      return;
    }
  if (fwrite (buf, 1, vlen, fp) != vlen)
    {
      fclose (fp);
      free (buf);
      unlink (path);
      return;
    }
  fclose (fp);
  free (buf);

  memset (&dwg, 0, sizeof (dwg));
  dwg.opts = 0;
  (void)dwg_read_file (path, &dwg);
  dwg_free (&dwg);
  unlink (path);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 58)
    return 0;

  /* New route first: R2007 header-variables decoding through the file API. */
  if (data[0] == 'A' && data[1] == 'C')
    run_r2007_file_variant (data, size);

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }
  return 0;
}