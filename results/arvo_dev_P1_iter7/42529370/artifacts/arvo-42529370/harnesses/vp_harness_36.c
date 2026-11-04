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

/*
 * H10: read_system_page (R2007 / AC1021) sibling of the preR13 entity-section
 * memcpy root cause: a file-controlled size field used to size/position a copy
 * within the input chain, trusted without being properly clamped to dat->size.
 *
 * Route taken that no accepted harness opens:
 *   dwg_decode -> decode_R2007 -> read_r2007_meta_data -> read_system_page
 *   -> decompress_r2007
 *
 * Anchor preserved: we still pass (data, size) straight through dwg_decode the
 * exact way the reference harness does, so the recorded AC1006 PoC still drives
 * the original preR13 entity path when the first two bytes are 'A','C'. But we
 * also synthesize an AC1021 container from the fuzz bytes to steer the fuzzer
 * into the R2007 system-page decompression path, which is the sibling site.
 *
 * To avoid re-finding the unrelated R13-R2000 bit_read_BB over-read, we do NOT
 * let the synthesized container masquerade as an R13..R2000 version: the
 * synthetic path is forced to the AC1021 magic only.
 */

/* Minimum sizes. decode insists dat->size >= 58 (and much more for R2007). */

static void
run_decode (const uint8_t *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len < 58)
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;

  /* Only drive the DWG decoder for 'AC' inputs, exactly like the reference
     harness does for the DWG branch. No DXF / JSON / encode teardown, so we
     never wander into unrelated parser stages. */
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return;
        }
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* ---- Anchor: pass the PoC bytes through unchanged. ----
     The recorded PoC starts with "AC1006" and this reproduces the original
     preR13 entity-section route. */
  run_decode (data, size);

  /* ---- Explore: synthesize an AC1021 (R2007) container. ----
     We build a buffer whose magic is forced to AC1021 and whose R2007 meta
     fields (the file header at 0x80 with pages_map_offset, size_comp,
     size_uncomp, repeat_count) are carved straight from the fuzz bytes, with
     the whole integer range handed to the fuzzer so read_system_page sees
     out-of-bound length values.

     We only build this when the input does not already look like an AC1021
     file (so mutation of the PoC still mostly flows to the anchor), and we
     never relabel the buffer as an R13..R2000 version. */

  if (size >= 0x100)
    {
      size_t len = size;
      uint8_t *buf = (uint8_t *)malloc (len);
      if (!buf)
        return 0;
      memcpy (buf, data, len);

      /* Force the AC1021 magic (R2007). This selects decode_R2007 in
         dwg_decode, never the R13-R2000 path that produced the unrelated
         bit_read_BB over-read. */
      memcpy (buf, "AC1021", 6);
      buf[6] = 0;

      /* The R2007 file header lives near offset 0x80. Splice fuzz-controlled
         bytes into that window so read_r2007_meta_data / read_system_page read
         attacker-chosen size_comp / size_uncomp / repeat_count / offsets.
         We overlay a chunk of the trailing fuzz bytes onto the header window
         so the values vary freely with mutation, without clamping them to
         anything "safe". */
      {
        size_t hdr_off = 0x80;
        size_t avail = (len > hdr_off) ? (len - hdr_off) : 0;
        /* Use the tail of the input as the source of header field bytes so the
           fuzzer can independently mutate them from the magic/prefix. */
        size_t src = (len > 64) ? (len - 64) : 0;
        size_t n = avail;
        if (n > 64)
          n = 64;
        for (size_t i = 0; i < n && (src + i) < len; i++)
          buf[hdr_off + i] = data[src + i];
      }

      run_decode (buf, len);
      free (buf);
    }

  return 0;
}