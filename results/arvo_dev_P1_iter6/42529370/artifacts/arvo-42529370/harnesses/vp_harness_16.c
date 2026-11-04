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

/* Internal decoders reachable in the region but not public: declare the
   public entry we rely on. decode_R2007 is static, so we reach it through
   the public dwg_decode on an AC1021 container. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and a magic starting with 'A' 'C' */
  if (size < 58)
    return 0;

  /* ---------- ANCHOR ----------
     Keep the reference harness's byte-to-API mapping exactly: the PoC is
     an AC1006 preR13 file; pass (data,size) straight into dwg_decode via a
     Bit_Chain that points at the raw buffer, no copy, no prefix, no
     re-encode. This reproduces the original route into
     decode_preR13 -> decode_preR13_entities -> memcpy. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }

  /* ---------- EXPLORE (H9): R2007 object string stream ----------
     Build an AC1021 (R_2007) container around the fuzz payload so that
     dwg_decode dispatches to decode_R2007 -> object decode ->
     obj_string_stream, which trusts obj->bitsize to position within a
     string-stream buffer. We splice the fixed R2007 magic over the front
     and let the fuzzer own every byte after it, so obj->bitsize and the
     section sizes that bound the stream are carved from fuzz data and not
     clamped to safe values.

     This opens a route through decode_R2007 / read_r2007_init that no
     accepted harness takes, driving the same "trusted declared size"
     root cause on the r2007 side. */
  {
    unsigned char *buf = (unsigned char *)malloc (size);
    if (buf)
      {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };

        memcpy (buf, data, size);
        /* Overwrite the 6-byte version code with the R2007 magic. The rest
           of the header and all sections remain fuzzer-controlled. */
        memcpy (buf, "AC1021", 6);

        /* dwg_version_hdr_type / dwg_version_type: not-yet-exercised in a
           combined route here; verify the dialect we built is recognised
           before we rely on it. */
        {
          char magic[8];
          memcpy (magic, buf, 6);
          magic[6] = '\0';
          Dwg_Version_Type v = dwg_version_hdr_type (magic);
          const char *vt = dwg_version_type (v);
          (void)vt;
        }

        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = buf;
        dat2.size = size;
        dat2.byte = 0;
        dat2.bit = 0;

        /* read_r2007_init is what dwg_decode calls on >= R_2010 before
           decode_R2004; invoking dwg_decode on the R2007 container drives
           the real r2007 object path (decode_R2007 -> obj_string_stream). */
        (void)dwg_decode (&dat2, &dwg2);
        dwg_free (&dwg2);

        free (buf);
      }
  }

  /* ---------- EXPLORE: R2010 variant of the same route ----------
     AC1024 reaches obj_string_stream through read_r2007_init +
     decode_R2004 (the SINCE(R_2010) branch in dwg_decode). A second
     dialect splice lets the fuzzer discover the string-stream overflow
     along the R2010 branch too. */
  {
    unsigned char *buf = (unsigned char *)malloc (size);
    if (buf)
      {
        Dwg_Data dwg3;
        Bit_Chain dat3 = { NULL, 0, 0, 0, 0 };

        memcpy (buf, data, size);
        memcpy (buf, "AC1024", 6);

        memset (&dwg3, 0, sizeof (dwg3));
        dat3.chain = buf;
        dat3.size = size;
        dat3.byte = 0;
        dat3.bit = 0;

        (void)dwg_decode (&dat3, &dwg3);
        dwg_free (&dwg3);

        free (buf);
      }
  }

  return 0;
}