#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Mimic the dwgbmp program (decode -> dwg_bmp -> bmp_free_dwg/dwg_free),
   but fully in memory. */
static void
bmp_route (unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  BITCODE_RL bmpsize = 0;
  unsigned char *bmp;
  int err;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = len;

  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL)
    {
      /* thumbnail extraction, as dwgbmp does before freeing */
      bmp = dwg_bmp (&dwg, &bmpsize);
      if (bmp && bmpsize && dwg.thumbnail.chain)
        {
          unsigned char *lo = dwg.thumbnail.chain;
          unsigned char *hi = lo + dwg.thumbnail.size;
          if (bmp < lo || bmp > hi || (size_t)bmpsize > (size_t)(hi - bmp))
            {
              fprintf (stderr,
                       "[oracle:bmp-bounds] dwg_bmp returned %u bytes at "
                       "offset %ld outside thumbnail of %lu bytes\n",
                       (unsigned)bmpsize, (long)(bmp - lo),
                       (unsigned long)dwg.thumbnail.size);
              abort ();
            }
        }
    }
  /* bmp_free_dwg -> dwg_free */
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  static const char *const magics[] = { "AC1012", "AC1014", "AC1015",
                                        "AC1018" };
  unsigned char *buf;
  size_t len;

  if (size < 2 || size > 0x40000)
    return 0;

  if (size > 6 && data[0] == 'A' && data[1] == 'C')
    {
      /* Anchor: same bytes-to-API mapping as the reference harness. */
      int preR13 = memcmp (data, "AC1012", 6) < 0;
      /* Steer away from the unrelated pre-R13 section-header overflow:
         keep pre-R13 inputs tiny (the PoC is 58 bytes). */
      if (preR13 && size > 64)
        return 0;
      buf = (unsigned char *)malloc (size);
      if (!buf)
        return 0;
      memcpy (buf, data, size);
      bmp_route (buf, size);
      free (buf);
      return 0;
    }

  /* Explore: build an R13+ container in the harness (thumbnail-bearing
     dialects), splice the fuzz bytes after the version magic. */
  {
    const char *magic = magics[data[0] & 3];
    const unsigned char *payload = data + 1;
    size_t plen = size - 1;
    len = 6 + plen;
    buf = (unsigned char *)malloc (len);
    if (!buf)
      return 0;
    memcpy (buf, magic, 6);
    memcpy (buf + 6, payload, plen);
    bmp_route (buf, len);
    free (buf);
  }
  return 0;
}