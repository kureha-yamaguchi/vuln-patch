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

/* Anchored pass: feed the bytes to dwg_decode exactly as the reference
   harness does (chain=data, size=size), so the recorded PoC still triggers. */
static void
run_decode (const uint8_t *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len <= 2)
    return;
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 3)
    return 0;

  /* ---- Pass 1: ANCHOR ----
     Drive the raw fuzz bytes straight into dwg_decode the same way the
     reference harness does. This reproduces the recorded R_2_0b entities
     crash and keeps the PoC a valid seed. */
  run_decode (data, size);

  /* ---- Pass 2: EXPLORE the EXTRAS_SECTION_INDEX path (H2) ----
     The R_2_0b versions return early in decode_preR13 before reaching
     decode_preR13_section(SECTION_EXTRAS). To make decode_preR13_entities be
     re-entered for the extras section with a file-controlled extras_size, we
     must present a version >= R_2_0b that does NOT take the early return, i.e.
     a later preR13 version such as AC1.50 / AC1012 (R_11 era). We build a
     modified copy of the fuzz buffer: force a known preR13 magic that reaches
     the extras path, and splice the extras_start/extras_size header fields
     from fuzz-controlled bytes so libFuzzer can push oversized values. */
  if (size >= 0x20)
    {
      size_t len = size;
      unsigned char *buf = (unsigned char *)malloc (len + 1);
      if (!buf)
        return 0;
      memcpy (buf, data, len);
      buf[len] = '\0';

      /* Choose a preR13 magic that is past R_2_0b so the SECTION_EXTRAS
         decode is actually reached. "AC1012" maps to an R_11-era version in
         LibreDWG's dwg_version_hdr_type table; if the carved selector bit is
         set, try "AC1004" instead to vary the version path. */
      if (data[2] & 1)
        memcpy (buf, "AC1012", 6);
      else
        memcpy (buf, "AC1004", 6);

      /* The preR13 header (read from dat->byte = 0x06 via header.spec) carries
         blocks_start/blocks_size and extras_start/extras_size among the first
         header fields. Rather than guess exact offsets, overwrite a controlled
         window of the header region with fuzz-derived bytes so the oversized
         extras_size value flows into:
            extras_end = extras_start + extras_size
         and then into decode_preR13_entities(size = extras_end-extras_start).
         We give the fuzzer the whole 32-bit range for these fields (no clamp). */
      if (len > 0x1a)
        {
          /* Splice 4 bytes at a header slot the fuzzer controls directly from
             the tail of the input, unmodified, so mutations can drive it to
             exceed dat->size (len). */
          uint32_t v = 0;
          v |= (uint32_t)data[size - 4];
          v |= (uint32_t)data[size - 3] << 8;
          v |= (uint32_t)data[size - 2] << 16;
          v |= (uint32_t)data[size - 1] << 24;
          /* place the oversized length into a header field region (0x14..0x18
             area, after the AC magic/preamble). Not re-encoding payload, just
             letting a file-supplied size field be large. */
          size_t off = 0x14;
          if (off + 4 <= len)
            {
              buf[off + 0] = (unsigned char)(v & 0xff);
              buf[off + 1] = (unsigned char)((v >> 8) & 0xff);
              buf[off + 2] = (unsigned char)((v >> 16) & 0xff);
              buf[off + 3] = (unsigned char)((v >> 24) & 0xff);
            }
          /* a second controllable slot for extras_start, taken from a
             different fuzz region */
          size_t off2 = 0x18;
          if (off2 + 4 <= len && len > 8)
            {
              buf[off2 + 0] = data[4];
              buf[off2 + 1] = data[5];
              buf[off2 + 2] = data[6];
              buf[off2 + 3] = data[7];
            }
        }

      run_decode (buf, len);
      free (buf);
    }

  return 0;
}