#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Public entry points we use. decode_R2007 is reached via dwg_decode when the
   magic is AC1021 (R_2007). dwg_version_type is a not-yet-exercised region fn. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* ---- Route 1: ANCHOR ----
     Feed (data,size) to dwg_decode exactly as the reference harness does,
     preserving the PoC bytes-to-API mapping (AC1006 => preR13 crash path). */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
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
          /* exercise a not-yet-covered region helper on the decoded state */
          const char *vt = dwg_version_type (dwg.header.from_version);
          (void)vt;
        }
      dwg_free (&dwg);
    }

  /* ---- Route 2: EXPLORE H7 (decompress_r2007) ----
     Build an AC1021 (R2007) container from the fuzz bytes and drive it through
     dwg_decode, which dispatches to decode_R2007 -> read_*_section ->
     decompress_r2007. We force the magic/version so the fuzzer starts inside
     the R2007 dialect, and splice fuzz bytes into the size/opcode/stream fields
     that drive the LZ decompressor. The controlling size fields come straight
     from the fuzz bytes (not clamped). */
  {
    /* Make a modifiable copy, large enough to carry an r2007 header region. */
    size_t blen = size;
    if (blen < 0x400)
      blen = 0x400;
    unsigned char *buf = (unsigned char *)malloc (blen);
    if (!buf)
      return 0;
    memset (buf, 0, blen);
    /* Copy the fuzz payload after the header region so mutations flow into the
       section data / compressed stream area. */
    {
      size_t off = 0x80;
      size_t n = size;
      if (off + n > blen)
        n = blen - off;
      memcpy (buf + off, data, n);
    }

    /* Fixed R2007 magic: "AC1021". dwg_version_hdr_type maps this to R_2007. */
    memcpy (buf, "AC1021", 6);
    buf[6] = 0x00;
    buf[7] = 0x00;

    /* The file header region for r2007 holds (little-endian) sizes that size
       the allocations and copies downstream. Splice fuzz-controlled values into
       a few header-position dwords so the fuzzer can drive section/page sizes
       (src_size / dst_size) into decompress_r2007 without clamping. */
    if (size >= 0x20)
      {
        /* position candidates in the early header area */
        size_t pos[] = { 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24 };
        size_t npos = sizeof (pos) / sizeof (pos[0]);
        for (size_t i = 0; i < npos && (i * 4 + 4) <= size; i++)
          {
            uint32_t v;
            memcpy (&v, data + i * 4, 4);
            if (pos[i] + 4 <= blen)
              memcpy (buf + pos[i], &v, 4);
          }
      }

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = buf;
      dat2.size = blen;
      dat2.byte = 0;
      dat2.bit = 0;

      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          const char *vt2 = dwg_version_type (dwg2.header.from_version);
          (void)vt2;
        }
      dwg_free (&dwg2);
    }

    free (buf);
  }

  return 0;
}