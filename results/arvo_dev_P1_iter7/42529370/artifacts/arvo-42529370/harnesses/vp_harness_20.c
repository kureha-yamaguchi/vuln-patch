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

/* Primary anchor: drive the raw fuzz bytes through dwg_decode exactly as the
   reference harness does (so the recorded AC1006 PoC still reaches
   decode_preR13 -> decode_preR13_entities -> memcpy unchanged).

   New route (H9): build an AC1021 (R2007) container from the same fuzz bytes
   and drive it through dwg_decode -> decode_R2007 -> read_2007_section_* ->
   read_data_section, letting the fuzzer own the page offsets / comp_size /
   data_size fields that the trusted-length copy depends on. This exercises
   decode_R2007 / read_r2007_init, functions not touched by prior harnesses. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Pass 1: anchor. Feed PoC bytes verbatim, same mapping as reference. */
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
          /* exercise a couple of post-decode region accessors without
             freeing/closing anything the library still owns at this point. */
          (void)dwg_model_space_object (&dwg);
        }
      dwg_free (&dwg);
    }

  /* ---- Pass 2: new route into the R2007 section reader.
     Build an AC1021 container around the fuzz bytes. We emit the fixed
     version magic that makes dwg_decode take the VERSION(R_2007) branch
     (decode_R2007), then splice the whole fuzz payload into the body so the
     fuzzer controls the R2007 file header / page map / section map fields
     (page offsets, comp_size, data_size) that read_data_section trusts. */
  {
    /* Need a buffer large enough for dwg_decode's minimum (dat->size >= 58),
       and decode_R2007 wants a real r2007 header region to parse. */
    size_t hdrlen = 0x80;
    size_t total = hdrlen + size;
    if (total < 1096)       /* r2007 smallest real file is ~1095 bytes */
      total = 1096;
    unsigned char *buf = (unsigned char *)calloc (total, 1);
    if (!buf)
      return 0;

    /* Version magic: AC1021 selects R_2007 in dwg_version_hdr_type. */
    memcpy (buf, "AC1021", 6);
    /* bytes 6..0x14 : fill with low values so the early header is parseable */
    for (size_t i = 6; i < 0x20 && i < total; i++)
      buf[i] = (i < 6) ? 0 : 0;

    /* Splice the fuzzer-owned payload right after the magic region, covering
       the r2007 file header fields (sections offset/size, page offset/size,
       and later the per-section data_size / per-page comp_size the copy uses).
       Give libFuzzer the whole range by not clamping these fields. */
    {
      size_t copy = size;
      if (copy > total - hdrlen)
        copy = total - hdrlen;
      memcpy (buf + hdrlen, data, copy);
      /* Also fold some fuzz bytes into the early r2007 header so the
         section-map / page-map sizing fields are mutable from byte 0 input. */
      if (size >= 32)
        memcpy (buf + 0x20, data, 32);
      else if (size)
        memcpy (buf + 0x20, data, size);
    }

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = buf;
      dat2.size = total;
      dat2.byte = 0;
      dat2.bit = 0;
      /* dwg_decode dispatches on the AC1021 magic to decode_R2007, which
         walks read_2007_section_* and read_data_section with the file's own
         lengths -- the H9 trust-the-section-length copy site. */
      (void)dwg_decode (&dat2, &dwg2);
      dwg_free (&dwg2);
    }

    free (buf);
  }

  return 0;
}