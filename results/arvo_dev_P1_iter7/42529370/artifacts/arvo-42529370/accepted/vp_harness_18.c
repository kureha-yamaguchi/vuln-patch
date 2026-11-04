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

/* Drive a fuzz-built buffer through dwg_decode. The library owns nothing of
   our stack dat; it reads dat->chain in place. */
static void
run_decode (const uint8_t *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;
  /* decode; whether critical or not, free what the library allocated */
  (void)dwg_decode (&dat, &dwg);
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Route 1 (NEW): AC1021 / R2007 container built in-harness ----
     Open the decode_R2007 -> read_2007_section_objects -> obj_string_stream
     route. We synthesise an R2007 magic/header scaffold and splice the
     fuzz bytes into the body so the fuzzer owns the object bitsize and the
     string-stream size words that obj_string_stream trusts. */
  if (size >= 0x80)
    {
      size_t r7len = size + 0x400;
      unsigned char *r7 = (unsigned char *)malloc (r7len);
      if (r7)
        {
          memset (r7, 0, r7len);
          /* R2007 magic -> dwg_version_hdr_type("AC1021") selects decode_R2007 */
          memcpy (r7, "AC1021", 6);
          /* bytes 6..0x7f: version meta region; seed from fuzz input so the
             R2007 header parsers and the Reed-Solomon header at 0x80 see
             fuzzer-controlled values rather than a fixed scaffold. */
          {
            size_t meta = size < (0x80 - 6) ? size : (size_t)(0x80 - 6);
            memcpy (r7 + 6, data, meta);
          }
          /* 0x80 onward: the R2007 encrypted/RS header + pages + object
             bodies. Fill with the whole fuzz payload so object bitsize and
             the string-stream data_size words (read by obj_string_stream)
             are fuzzer-owned. */
          memcpy (r7 + 0x80, data, size);
          /* some trailing slack already zeroed */
          run_decode (r7, r7len);
          free (r7);
        }
    }

  /* ---- Route 2 (ANCHOR): the recorded PoC path ----
     Keep the reference harness's exact byte-to-API mapping so the seeded
     PoC still reaches the pre-R13 decode_preR13_entities memcpy. But steer
     AWAY from the unrelated R13-R2000 header-variable parser: only let the
     buffer through to dwg_decode when the magic is a pre-R13 version
     (AC1.x .. AC1009) or an R2007 version. Mutated magics that would land
     in AC1012..AC1018 (R13-R2000) are rejected here, so the set's crashes
     come from the trusted-section-bounds region, not bit_read_B/BB. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      int allow = 0;
      char magic[8];
      memset (magic, 0, sizeof (magic));
      memcpy (magic, data, size < 6 ? size : 6);

      /* pre-R13 dialects reach decode_preR13 (the root-cause region) */
      if (!memcmp (magic, "AC1006", 6)   /* R10 */
          || !memcmp (magic, "AC1009", 6)   /* R11/R12 */
          || !memcmp (magic, "AC1004", 6)   /* R9 */
          || !memcmp (magic, "AC1002", 6)   /* R2.6 */
          || !memcmp (magic, "AC1003", 6)   /* R2.5 */
          || !memcmp (magic, "AC1.50", 6)   /* R2.0 */
          || !memcmp (magic, "AC2.10", 6)   /* R2.10 */
          || !memcmp (magic, "AC1021", 6))  /* R2007 (obj_string_stream) */
        allow = 1;

      if (allow)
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
              /* Non-critical decode: exercise the resolve path over the
                 (possibly over-sized) pre-R13 objects the decoder produced.
                 dwg_resolve_objectrefs_silent is in the region and not yet
                 exercised by the set. */
              dwg_resolve_objectrefs_silent (&dwg);
            }
          dwg_free (&dwg);
        }
    }

  return 0;
}