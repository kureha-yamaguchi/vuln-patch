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

/* H8: obj_string_stream, reached via
   dwg_decode -> decode_R2007 -> read_2007_section_objects
   -> dwg_decode_add_object -> obj_string_stream
   Root cause: a size/position field taken from the file is used to move
   str->byte backward / position within chain without being fully bounded
   against the real chain size -- the same "length from file used to
   position or copy within chain" assumption as the preR13 entities memcpy. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* --- ANCHOR ---------------------------------------------------------
     Feed the raw bytes to dwg_decode exactly as the reference harness
     does: dat.chain = data, dat.size = size, nothing consumed, nothing
     re-encoded. The recorded AC1006 PoC therefore still reaches
     decode_preR13 -> decode_preR13_entities and faults at the known site
     on the vulnerable build. */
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
          /* exercise additional region entry points on the decoded state */
          (void)dwg_model_space_object (&dwg);
        }
      dwg_free (&dwg);
    }

  /* --- EXPLORE (H8) ---------------------------------------------------
     Build an AC1021 (R2007) container around the fuzzer-owned bytes so
     dwg_decode takes the decode_R2007 branch. The R2007 file header is a
     Reed-Solomon encoded blob at 0x80; we cannot forge a valid RS header
     cheaply, so instead we splice the fuzz bytes into the regions that the
     R2007 decoder reads (system/section pages and the object bitsize /
     string-stream size words) and let the library's own parser walk it.
     Even when header validation rejects early, mutation of these bytes
     drives read_r2007_init / decode_R2007 and, when the pages map parses,
     the object stream into obj_string_stream with a fuzzer-controlled
     bitsize and string size word -- the H8 site. We never clamp those
     fields to "safe" values. */
  {
    /* minimum size for dwg_decode's own smallest-file guard (58) plus the
       R2007 header region at 0x80. Give headroom for pages/objects. */
    const size_t HDR = 0x100;
    if (size >= 16)
      {
        size_t total = HDR + size;
        unsigned char *buf = (unsigned char *)malloc (total);
        if (buf)
          {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };

            memset (buf, 0, total);
            /* R2007 magic -> dwg_version_hdr_type returns R_2007,
               dwg_decode dispatches to decode_R2007. */
            memcpy (buf, "AC1021", 6);
            /* bytes 6..0x7f: codepage / preview / header prelude.
               Splice fuzz bytes so the fuzzer owns these too. */
            {
              size_t n = size < (0x80 - 6) ? size : (0x80 - 6);
              memcpy (buf + 6, data, n);
            }
            /* 0x80 onward: the RS-encoded R2007 file header + page map.
               Hand the whole fuzz payload here so mutations shape the
               page offsets, section sizes and object bitsize / string
               size words that obj_string_stream trusts. */
            memcpy (buf + HDR, data, size);

            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = buf;
            dat2.size = total;
            dat2.byte = 0;
            dat2.bit = 0;

            /* This runs fully on the FIXED build (the preR13 crash is a
               different dialect); on any build it drives decode_R2007 and,
               when the header parses, obj_string_stream with attacker
               sizes. */
            if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
              {
                (void)dwg_model_space_object (&dwg2);
              }
            dwg_free (&dwg2);
            free (buf);
          }
      }
  }

  return 0;
}