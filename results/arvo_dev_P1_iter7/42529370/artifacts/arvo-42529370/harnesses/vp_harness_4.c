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
 * H3: decode_preR13_entities, R11 (AC1009) sentinel/CRC path.
 *
 * Route-in: dwg_decode -> decode_preR13 -> decode_preR13_entities.
 *
 * The reference harness feeds (data, size) directly to dwg_decode when the
 * first two bytes are 'A','C'. We keep that mapping exactly, but splice an
 * AC1009 (R11) magic over the front and carve the controlling header fields
 * (entities_start / entities_end, blocks/extras bounds) from the fuzz bytes,
 * so the fuzzer starts inside the R11 dialect rather than the R10 PoC dialect.
 *
 * In R11, decode_preR13_entities computes real_start = start - 16 and reads a
 * sentinel before the copy loop; with start < 16 the RL underflows and the
 * UNKNOWN_UNTIL / "start == dat->byte" logic copies with a wrapped bound.
 *
 * We deliberately avoid the R13/R2000 header-variable decoder (a different,
 * unrelated bug lives there): the AC1009 magic forces the PRE(R_13b1) branch
 * in dwg_decode, which only ever calls decode_preR13.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; keep a bit of slack. */
  if (size < 0x1f0)
    return 0;

  /* Make our own mutable copy so we can impose the R11 container without
     mangling the fuzzer's view of the input length. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the R11 (AC1009) dialect so dwg_decode takes PRE(R_13b1) ->
     decode_preR13, and so decode_preR13_entities takes the SINCE(R_11)
     sentinel/real_start-=16 path. This is the branch the recorded R10 PoC
     never exercises. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '0';
  buf[5] = '9';

  /* Carve the controlling header fields from the tail of the fuzz input and
     splice them into the pre-R13 header locations (see header.spec layout,
     read starting at dat->byte = 0x06 in decode_preR13). We give the fuzzer
     the whole range for these: small entities_start (< 16 to underflow
     real_start in R11), an entities_end far past EOF, and oversized
     blocks/extras bounds for the second/third section passes.

     Field offsets in the pre-R13 header (RL little-endian):
       0x14 : entities_start
       0x18 : entities_end
       0x1c : blocks_start
       0x20 : blocks_size   (masked to 24 bits, never checked vs dat->size)
       0x24 : extras_start
       0x28 : extras_size

     We derive the raw 32-bit values from fuzz bytes so mutations drive them. */
  if (size >= 0x2c)
    {
      /* entities_start: keep small (0..15) to exercise the R11 underflow of
         real_start = start - 16. Take low nibble from a fuzz byte. */
      uint32_t ent_start = (uint32_t)(data[size - 1] & 0x0f);
      /* entities_end: large, past EOF, from fuzz bytes. */
      uint32_t ent_end = (uint32_t)data[size - 2]
                         | ((uint32_t)data[size - 3] << 8)
                         | ((uint32_t)data[size - 4] << 16)
                         | ((uint32_t)data[size - 5] << 24);
      /* blocks_start / blocks_size */
      uint32_t blk_start = (uint32_t)data[size - 6]
                           | ((uint32_t)data[size - 7] << 8);
      uint32_t blk_size = (uint32_t)data[size - 8]
                          | ((uint32_t)data[size - 9] << 8)
                          | ((uint32_t)data[size - 10] << 16);
      /* extras_start / extras_size */
      uint32_t ext_start = (uint32_t)data[size - 11]
                           | ((uint32_t)data[size - 12] << 8);
      uint32_t ext_size = (uint32_t)data[size - 13]
                          | ((uint32_t)data[size - 14] << 8)
                          | ((uint32_t)data[size - 15] << 16);

#define PUT_RL(off, v)                                                         \
  do                                                                           \
    {                                                                          \
      buf[(off) + 0] = (unsigned char)((v) & 0xff);                            \
      buf[(off) + 1] = (unsigned char)(((v) >> 8) & 0xff);                     \
      buf[(off) + 2] = (unsigned char)(((v) >> 16) & 0xff);                    \
      buf[(off) + 3] = (unsigned char)(((v) >> 24) & 0xff);                    \
    }                                                                          \
  while (0)

      PUT_RL (0x14, ent_start);
      PUT_RL (0x18, ent_end);
      PUT_RL (0x1c, blk_start);
      PUT_RL (0x20, blk_size);
      PUT_RL (0x24, ext_start);
      PUT_RL (0x28, ext_size);
#undef PUT_RL
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same byte-to-API mapping as the reference harness: pass (chain, size)
     straight to dwg_decode. The AC1009 magic guarantees PRE(R_13b1) and
     thus the decode_preR13 -> decode_preR13_entities route we are probing. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}