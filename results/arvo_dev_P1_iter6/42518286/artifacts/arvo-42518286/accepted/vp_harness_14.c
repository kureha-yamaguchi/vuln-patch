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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* Anchor: feed (data,size) to dwg_decode exactly like the reference harness,
   then dwg_free. This preserves the recorded PoC's byte-to-API mapping so the
   known double-free is still reachable.
   Explore: build an AC1018 (R2004+) sectioned container from the fuzz bytes and
   drive it through the same dwg_decode + dwg_free path, so on the fixed build
   the fuzzer reaches dwg_free_summaryinfo / dwg_free_appinfo (H8). */

static void run_decode_free (const unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  dat.chain = (unsigned char *)buf;
  dat.size = len;
  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  /* Successful (or soft-error) decode: free exercises the header-vars,
     summaryinfo and appinfo frees on whatever the decoder built. */
  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 3)
    return 0;

  /* ----- Anchor path: reference-harness dispatch on leading 'AC' ----- */
  /* This is byte-for-byte how examples/llvmfuzz.c feeds a DWG input:
     raw (data,size) into dwg_decode, then dwg_free. Keeps the PoC valid. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      run_decode_free (data, size);
    }

  /* ----- Exploration path: synthesize an AC1018 (R2004+) container -----
     Regardless of the leading bytes, also build an AC1018-magic buffer and
     splice the fuzz bytes into the body (where the R2004 encrypted file
     header, section map, SummaryInfo and AppInfo section payloads live).
     This starts the decoder inside the R2004+ dialect so dwg_free reaches
     dwg_free_summaryinfo / dwg_free_appinfo along a path the r11-confined
     fix never touches. The fuzzer owns everything after the 6-byte magic. */
  {
    /* R2004 file header is version-string "AC1018" + 128-bit padding etc.
       We emit the magic verbatim and let the fuzz bytes fill the rest so
       libFuzzer can discover valid section descriptors / payloads. */
    static const char ac1018_magic[6] = { 'A', 'C', '1', '0', '1', '8' };

    size_t body = size;              /* fuzz-owned body */
    size_t total = 6 + body;
    unsigned char *buf = (unsigned char *)malloc (total ? total : 1);
    if (buf)
      {
        memcpy (buf, ac1018_magic, 6);
        if (body)
          memcpy (buf + 6, data, body);

        /* Give the fuzzer control over a couple of early header bytes that
           influence whether decode_r2004 reaches the section parsing:
           byte 6 onwards is already its payload, so no clamping needed. */
        run_decode_free (buf, total);
        free (buf);
      }
  }

  /* ----- Second exploration: AC1021 (R2007) variant, same section frees -----
     A different R2004+ dialect takes different branches in the section decode,
     so summaryinfo/appinfo may be left partially initialised differently. */
  {
    static const char ac1021_magic[6] = { 'A', 'C', '1', '0', '2', '1' };
    size_t body = size;
    size_t total = 6 + body;
    unsigned char *buf = (unsigned char *)malloc (total ? total : 1);
    if (buf)
      {
        memcpy (buf, ac1021_magic, 6);
        if (body)
          memcpy (buf + 6, data, body);
        run_decode_free (buf, total);
        free (buf);
      }
  }

  return 0;
}