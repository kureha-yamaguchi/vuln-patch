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
 * H7: encode_preR13_entities roundtrip.
 *
 * Route: splice fuzz bytes into a pre-R13 (AC1006/R10) container, decode it
 * with dwg_decode, and whenever the decode is non-critical, drive the
 * resulting Dwg_Data back through dwg_encode -> encode_preR13 ->
 * encode_preR13_entities.  The encoder walks the objects the overlong decode
 * produced, re-emitting obj->size and unknown buffers while trusting the
 * decoder's sizes/addresses -- the same "length from file used to copy/position
 * within chain" root cause, but on the WRITE side, a path no accepted harness
 * exercises (dwg_encode is new to this set).
 *
 * The fuzzer owns the whole input: we only pin the magic (so the pre-R13
 * branch is taken) and splice fuzz bytes into the header section-bound fields
 * that control the trusted copy; everything else is mutable.
 */

static void
set_rl (uint8_t *buf, size_t sz, size_t off, uint32_t v)
{
  if (off + 4 <= sz)
    {
      buf[off + 0] = (uint8_t)(v & 0xff);
      buf[off + 1] = (uint8_t)((v >> 8) & 0xff);
      buf[off + 2] = (uint8_t)((v >> 16) & 0xff);
      buf[off + 3] = (uint8_t)((v >> 24) & 0xff);
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0 early; keep the work meaningful. */
  if (size < 0x200)
    return 0;

  /* Build the container in the harness: copy fuzz bytes, then pin the magic
     and splice the controlling header fields from the fuzz bytes themselves.
     We give libFuzzer the whole range of those fields (no clamping). */
  size_t sz = size;
  uint8_t *buf = (uint8_t *)malloc (sz + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, sz);
  buf[sz] = '\0';

  /* AC1006 == R10 -> selects the decode_preR13 path (same as the PoC). */
  memcpy (buf, "AC1006", 6);

  /* Carve the section-bound controlling values from the tail of the fuzz
     input and splice them into the header region (~0x14..0x2c area) where
     decode_preR13 reads entities_start/end, blocks_start/size, extras.
     This lets the fuzzer steer the trusted copy sizes directly while the
     rest of the stream remains mutable to grow real objects. */
  {
    uint32_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    if (sz >= 16)
      {
        c0 = (uint32_t)data[sz - 4] | ((uint32_t)data[sz - 3] << 8)
             | ((uint32_t)data[sz - 2] << 16) | ((uint32_t)data[sz - 1] << 24);
        c1 = (uint32_t)data[sz - 8] | ((uint32_t)data[sz - 7] << 8)
             | ((uint32_t)data[sz - 6] << 16) | ((uint32_t)data[sz - 5] << 24);
        c2 = (uint32_t)data[sz - 12] | ((uint32_t)data[sz - 11] << 8)
             | ((uint32_t)data[sz - 10] << 16) | ((uint32_t)data[sz - 9] << 24);
        c3 = (uint32_t)data[sz - 16] | ((uint32_t)data[sz - 15] << 8)
             | ((uint32_t)data[sz - 14] << 16) | ((uint32_t)data[sz - 13] << 24);
      }
    /* header.spec reads these at dat->byte starting 0x06; the entities/blocks/
       extras RLs for R10 sit in the low header.  Splice the fuzzed values. */
    set_rl (buf, sz, 0x14, c0); /* entities_start / region bound */
    set_rl (buf, sz, 0x18, c1); /* entities_end */
    set_rl (buf, sz, 0x1c, c2); /* blocks_start / size */
    set_rl (buf, sz, 0x20, c3); /* extras_start / size */
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = sz;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  /* Only re-encode when the decode produced a usable object set, mirroring
     the reference harness's CRITICAL gate.  On the fixed build (where the
     decode-side read is clamped) this is where the NEW route begins. */
  if (error < DWG_ERR_CRITICAL)
    {
      Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
      /* Encode to the same pre-R13 dialect we decoded from, so the writer
         takes the encode_preR13 -> encode_preR13_entities path for the
         entities, blocks and extras sections. */
      dwg.header.version = dwg.header.from_version;
      out_dat.version = dwg.header.version;
      out_dat.from_version = dwg.header.from_version;
      out_dat.opts = dwg.opts;

      (void)dwg_encode (&dwg, &out_dat);

      if (out_dat.chain)
        free (out_dat.chain);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}