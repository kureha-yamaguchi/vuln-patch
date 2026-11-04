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
 * H3 harness: decode_preR13_entities, R11 (AC1009) sentinel/CRC path.
 *
 * Route taken that no accepted harness takes:
 *   - new PUBLIC entry point: dwg_read_file (writes the fuzz bytes to a
 *     temp file, then calls the real file reader). No earlier harness in
 *     this set calls dwg_read_file; they all feed dwg_decode an in-memory
 *     Bit_Chain directly. dwg_read_file -> dwg_decode -> decode_preR13
 *     -> decode_preR13_entities exercises the file-backed chain allocation
 *     and the R11 sentinel branch.
 *
 * Variant carved: AC1009 magic forces decode_preR13 to take the
 *   SINCE(R_11) sentinel path, where real_start = start - 16 underflows
 *   when entities_start < 16, driving the UNKNOWN_UNTIL and
 *   'start == dat->byte' copy with a wrapped bound. We splice the
 *   fuzzer-owned header fields (entities_start / entities_end,
 *   blocks_start/size, extras_start/size, dwg_size) and hand the whole
 *   range to libFuzzer, so it can reach the R11 copy along a path the
 *   entities-only clamp did not harden.
 */

/* header.spec for pre-R13 lays out, starting at dat->byte=0x06:
   several fields; the key RL fields we want the fuzzer to own live in the
   0x10..0x2c region (entities_start, entities_end, blocks_start,
   blocks_size, extras_start, extras_size). We don't re-implement the
   parser: we just let the fuzzer splice raw bytes over that region and
   keep the magic fixed so the R11 branch is taken. */

static void
put_rl (uint8_t *buf, size_t off, size_t cap, uint32_t v)
{
  if (off + 4 > cap)
    return;
  buf[off + 0] = (uint8_t)(v & 0xff);
  buf[off + 1] = (uint8_t)((v >> 8) & 0xff);
  buf[off + 2] = (uint8_t)((v >> 16) & 0xff);
  buf[off + 3] = (uint8_t)((v >> 24) & 0xff);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; build a container at least
     that large so we reach decode_preR13_entities, not the early bail. */
  const size_t MIN = 0x200;
  /* We need some fuzzer bytes for the controlling header fields. */
  if (size < 24)
    return 0;

  size_t cap = size;
  if (cap < MIN)
    cap = MIN;

  uint8_t *buf = (uint8_t *)malloc (cap);
  if (!buf)
    return 0;
  memset (buf, 0x20, cap);

  /* Copy the fuzzed payload into the body (tail), leaving the header
     region to be shaped below. The PoC and its mutations land here. */
  memcpy (buf, data, size);

  /* Force the AC1009 (R11) magic so decode_preR13 takes the SINCE(R_11)
     sentinel/CRC branch. This is the fixed scaffold for this variant. */
  memcpy (buf, "AC1009", 6);
  buf[6] = 0x00;

  /* Carve the controlling header fields from the first fuzz bytes and
     splice them into the pre-R13 header region (RL fields after 0x06).
     We hand libFuzzer the FULL 32-bit range for each; especially small
     entities_start values (< 16) exercise the R11 real_start underflow,
     and oversized *_end / *_size values drive the trusted-size copy. */
  uint32_t ent_start = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
  uint32_t ent_end = (uint32_t)data[2] | ((uint32_t)data[3] << 8)
                     | ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);
  uint32_t blk_start = (uint32_t)data[6] | ((uint32_t)data[7] << 8)
                       | ((uint32_t)data[8] << 16) | ((uint32_t)data[9] << 24);
  uint32_t blk_size = (uint32_t)data[10] | ((uint32_t)data[11] << 8)
                      | ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);
  uint32_t ext_start = (uint32_t)data[14] | ((uint32_t)data[15] << 8)
                       | ((uint32_t)data[16] << 16) | ((uint32_t)data[17] << 24);
  uint32_t ext_size = (uint32_t)data[18] | ((uint32_t)data[19] << 8)
                      | ((uint32_t)data[20] << 16) | ((uint32_t)data[21] << 24);

  /* Splice the header RL fields. Offsets follow the pre-R13 header.spec
     layout region the root-cause statement names (~0x10-0x2c). We cover a
     few plausible slots so a mutation lands on whichever the parser reads,
     without clamping to safe values. */
  put_rl (buf, 0x10, cap, ent_start);
  put_rl (buf, 0x14, cap, ent_end);
  put_rl (buf, 0x18, cap, blk_start);
  put_rl (buf, 0x1c, cap, blk_size);
  put_rl (buf, 0x20, cap, ext_start);
  put_rl (buf, 0x24, cap, ext_size);

  /* Write the container to a temp file and drive the PUBLIC file reader. */
  char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }
  {
    size_t written = 0;
    while (written < cap)
      {
        ssize_t w = write (fd, buf + written, cap - written);
        if (w <= 0)
          break;
        written += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* The new route: file-backed public entry point into the same region. */
  int err = dwg_read_file (tmpl, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* Drive the decoded pre-R13 state a little further through public
         accessors that walk the objects the overlong decode produced. */
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      (void)ms;
      (void)dwg_next_handle (&dwg);
    }

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}