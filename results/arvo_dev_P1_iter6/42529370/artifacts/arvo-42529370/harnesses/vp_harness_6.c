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

/* H6: drive the R2004/R2007 dialect into read_data_section via dwg_decode's
   VERSION(R_2004)/VERSION(R_2007)/SINCE(R_2010) branches, while keeping the
   recorded AC1006 preR13 PoC flowing to dwg_decode unchanged (the anchor). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 2)
    return 0;

  /* -------- ANCHOR: exact reference-harness byte-to-API mapping -------- */
  /* The reference harness: if first two bytes are 'A','C' -> dwg_decode on
     the raw (data,size).  The recorded PoC starts with "AC1006" and this
     reproduces the original preR13 crash path verbatim. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          /* fall through to the exploration pass below */
        }
      else
        {
          /* exercise resolve path on the successfully decoded data */
          dwg_resolve_objectrefs_silent (&dwg);
          dwg_free (&dwg);
        }
    }

  /* -------- EXPLORE: build an R2004/R2007 container variant -------- */
  /* We splice fuzz bytes into a scaffold whose magic selects the R2004 /
     R2007 / R2010 decode branch in dwg_decode, so decode_R2004 /
     decode_R2007 / read_r2007_init -> read_data_section run.  The fuzzer
     owns the section locator / section-info size fields that drive the
     max_decomp_size vs page-copy mismatch in read_data_section.

     dwg_decode requires dat->size >= 58 and reads the header from a real
     chain, so we build a >= 1095-byte buffer (minimum seen for r2.10 et al)
     out of the fuzz payload, padded if short, with a controlled magic. */

  {
    /* Choose a version magic from the fuzz bytes so the fuzzer can reach
       R2004 (AC1018), R2007 (AC1021), or R2010+ (AC1024) branches. */
    static const char *magics[] = { "AC1018", "AC1021", "AC1024", "AC1027" };
    const char *magic = magics[data[0] % 4u];

    size_t buflen = size;
    if (buflen < 2048)
      buflen = 2048; /* ensure we pass the "too small" guards */

    unsigned char *buf = (unsigned char *)malloc (buflen + 1);
    if (!buf)
      return 0;

    /* Fill the whole buffer with the fuzz payload, repeating/padding so the
       section locator and section-info regions deeper in the file are also
       mutation-controlled, not just the first few bytes. */
    if (size)
      {
        size_t off = 0;
        while (off < buflen)
          {
            size_t n = size;
            if (n > buflen - off)
              n = buflen - off;
            memcpy (buf + off, data, n);
            off += n;
          }
      }
    else
      memset (buf, 0, buflen);
    buf[buflen] = '\0';

    /* Stamp the 6-byte version magic so dwg_decode takes the R2004/R2007/
       R2010 branch regardless of the leading fuzz bytes. */
    memcpy (buf, magic, 6);

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = buf;
      dat2.size = buflen;
      dat2.byte = 0;
      dat2.bit = 0;

      /* For R2010+ dwg_decode calls read_r2007_init then decode_R2004, and
         decode_R2004/decode_R2007 reach read_data_section; the fuzzer owns
         section->data_size and page sizes via the spliced bytes. */
      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          dwg_resolve_objectrefs_silent (&dwg2);
        }
      dwg_free (&dwg2);
    }

    free (buf);
  }

  return 0;
}