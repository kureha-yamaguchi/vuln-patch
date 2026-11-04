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

/* H8: drive an R2004/R2007 container through dwg_decode so the dispatcher
   routes to decode_R2004 -> read_R2004_section_* -> read_data_section, whose
   max_decomp_size = section->data_size is only capped at 790Mb and trusted
   against page copy lengths -- the same unvalidated-length-vs-buffer
   assumption as the preR13 entities memcpy, but in a different dialect.

   We also keep the reference harness's exact byte-to-API mapping for the
   recorded PoC (AC1006 preR13) as the anchor, so the seeded PoC still drives
   the original region. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* ----- Route 1 (NEW): synthesize an R2004 (AC1018) container from the
     fuzz bytes and feed it to dwg_decode, forcing the decode_R2004 branch
     (NOT decode_R13_R2000, so we steer away from the unrelated
     bit_read_B/BB header-variable overreads). The fuzzer owns everything
     after the fixed magic, including the R2004 file header / section map
     fields that end up as section->data_size and page sizes consumed by
     read_data_section. ----- */
  {
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (buf)
      {
        memcpy (buf, data, n);
        buf[n] = '\0';
        /* Force the R2004 magic so dwg_decode dispatches to decode_R2004.
           The vulnerable branch requires VERSION (R_2004). "AC1018" is the
           R_2004 version code. Overwrite the first 6 bytes; the rest of the
           (fuzzed) buffer forms the r2004 header / section & page maps. */
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '1';
        buf[5] = '8';

        {
          Dwg_Data dwg;
          Bit_Chain dat = { NULL, 0, 0, 0, 0 };
          memset (&dwg, 0, sizeof (dwg));
          dat.chain = buf;
          dat.size = n;
          dat.byte = 0;
          dat.bit = 0;
          /* dwg_decode: AC1018 -> decode_R2004 -> read_R2004_section_map /
             read_data_section. This is the H8 route; none of the accepted
             harnesses drive decode_R2004 / read_data_section. */
          (void)dwg_decode (&dat, &dwg);
          dwg_free (&dwg);
        }
        free (buf);
      }
  }

  /* ----- Route 1b (NEW): also try the R2007 (AC1021) dispatch, which uses
     the parallel r2007 read_data_section implementation directly. Same
     fuzz-owned section/page sizes, different sentinel/branch. ----- */
  {
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (buf)
      {
        memcpy (buf, data, n);
        buf[n] = '\0';
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '2';
        buf[5] = '1';

        {
          Dwg_Data dwg;
          Bit_Chain dat = { NULL, 0, 0, 0, 0 };
          memset (&dwg, 0, sizeof (dwg));
          dat.chain = buf;
          dat.size = n;
          dat.byte = 0;
          dat.bit = 0;
          (void)dwg_decode (&dat, &dwg);
          dwg_free (&dwg);
        }
        free (buf);
      }
  }

  /* ----- Anchor: keep the reference harness's byte-to-API mapping exactly
     so the recorded PoC (AC1006...) still drives the original preR13
     region. The reference harness passes (data,size) straight to dwg_decode
     when chain[0]=='A' && chain[1]=='C'. We do the same, unmodified. ----- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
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
          return 0;
        }
      dwg_free (&dwg);
    }

  return 0;
}