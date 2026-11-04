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

/*
 * Route: file-based public entry point dwg_read_file() (as used by the
 * dwg2SVG / dwgbmp programs), then dwg_bmp() on success (the dwgbmp path),
 * then dwg_free() like those programs' teardown.  The input bytes are the
 * DWG file content verbatim, so the recorded PoC stays a valid seed.
 */

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

static int
write_tmp (const unsigned char *data, size_t size, char *path, size_t plen)
{
  FILE *fp;
  snprintf (path, plen, "/tmp/llvmfuzz_rf_%d.dwg", (int)getpid ());
  path[plen - 1] = '\0';
  fp = fopen (path, "wb");
  if (!fp)
    return 0;
  if (size && fwrite (data, 1, size, fp) != size)
    {
      fclose (fp);
      unlink (path);
      return 0;
    }
  fclose (fp);
  return 1;
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  char path[256];
  int error;

  /* stay on the DWG input path, as the reference harness does */
  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  memset (&dwg, 0, sizeof (dwg));

  if (write_tmp (data, size, path, sizeof (path)))
    {
      error = dwg_read_file (path, &dwg);
      unlink (path);
    }
  else
    {
      /* fallback: in-memory decode with the same bytes */
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      dat.chain = (unsigned char *)data;
      dat.size = size;
      error = dwg_decode (&dat, &dwg);
    }

  if (error >= DWG_ERR_CRITICAL)
    {
      /* same teardown as dwg2SVG/dwgbmp on failure */
      dwg_free (&dwg);
      return 0;
    }

  /* dwgbmp path: extract the thumbnail bitmap */
  {
    BITCODE_RL bmp_size = 0;
    unsigned char *bmp = dwg_bmp (&dwg, &bmp_size);
    if (bmp && bmp_size && dwg.thumbnail.chain)
      {
        unsigned char *start = dwg.thumbnail.chain;
        unsigned char *end = dwg.thumbnail.chain + dwg.thumbnail.size;
        if (bmp < start || bmp > end)
          {
            fprintf (stderr,
                     "[oracle:bmp-ptr] dwg_bmp returned pointer outside "
                     "thumbnail buffer\n");
            abort ();
          }
        if ((size_t)bmp_size > (size_t)(end - bmp))
          {
            fprintf (stderr,
                     "[oracle:bmp-size] dwg_bmp size %u exceeds thumbnail "
                     "remaining %lu\n",
                     (unsigned)bmp_size, (unsigned long)(end - bmp));
            abort ();
          }
        /* touch first and last byte so ASan validates the range */
        {
          volatile unsigned char sink = bmp[0];
          sink ^= bmp[bmp_size - 1];
          (void)sink;
        }
      }
  }

  dwg_free (&dwg);

  /* oracle: after dwg_free, object counts must be reset */
  if (dwg.num_objects != 0 || dwg.num_classes != 0
      || dwg.num_object_refs != 0)
    {
      fprintf (stderr, "[oracle:free-reset] counts not reset after dwg_free\n");
      abort ();
    }
  return 0;
}