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
 * H7: encode_preR13_entities (encode round-trip mode)
 *
 * Route: decode an AC1006 (preR13) input into a Dwg_Data, then re-encode it
 * via the public dwg_encode(). encode_preR13_entities iterates
 * dwg->object[0..num_objects-1] trusting the num_objects / object sizes that
 * the decode populated from unchecked file fields. If the decode side set up
 * an inconsistent object vector (entity counts/types from unvalidated header
 * fields), the encoder walks it the same unbounded way the decoder copied the
 * section.
 *
 * New route vs. existing set: this harness calls dwg_encode (not called by any
 * accepted harness), driving the parsed state back out through the encode
 * path to reach encode_preR13_entities.
 *
 * The reference harness feeds (data,size) straight into dwg_decode with the
 * AC magic in the first bytes; we preserve that bytes->API mapping, but we
 * splice in the fixed AC1006 magic so the fuzzer starts inside the preR13
 * dialect, and we carve a few controlling header-ish bytes from the fuzz
 * input and leave them free (unclamped).
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least the minimum the preR13 decoder itself requires (0x1f0),
     plus a little room for the header fields we splice. */
  if (size < 0x200)
    return 0;

  /* Build the container in-harness: force the AC1006 (preR13 / PRE(R_13b1))
     path, then let the rest of the fuzz bytes own the header fields that set
     the section bounds / entity counts. We copy so we own a mutable, NUL
     terminated buffer. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Fixed magic that selects the preR13 (AC1006) dialect. */
  memcpy (buf, "AC1006", 6);

  /* The decode_preR13 path reads the header fields starting at 0x06 via
     header.spec. blocks_start/blocks_size/extras_start/extras_size and
     entities bounds come from there. We explicitly carve a handful of the
     controlling field bytes from the tail of the fuzz input and OR them into
     the header area so the fuzzer owns the section offsets/counts without us
     clamping them. */
  {
    /* pick carved values from the fuzz input itself */
    size_t carve = size - 16;
    uint32_t v0 = (uint32_t)data[carve + 0] | ((uint32_t)data[carve + 1] << 8)
                  | ((uint32_t)data[carve + 2] << 16)
                  | ((uint32_t)data[carve + 3] << 24);
    uint32_t v1 = (uint32_t)data[carve + 4] | ((uint32_t)data[carve + 5] << 8)
                  | ((uint32_t)data[carve + 6] << 16)
                  | ((uint32_t)data[carve + 7] << 24);
    /* Splice into the header field region (just after the magic area). These
       offsets are within the preR13 header.spec region; writing them lets the
       fuzzer steer entities/blocks/extras bounds. Fully fuzzer-controlled,
       unclamped. */
    if (0x0e + 4 <= size)
      {
        buf[0x0e] = (unsigned char)(v0 & 0xff);
        buf[0x0f] = (unsigned char)((v0 >> 8) & 0xff);
        buf[0x10] = (unsigned char)((v0 >> 16) & 0xff);
        buf[0x11] = (unsigned char)((v0 >> 24) & 0xff);
      }
    if (0x12 + 4 <= size)
      {
        buf[0x12] = (unsigned char)(v1 & 0xff);
        buf[0x13] = (unsigned char)((v1 >> 8) & 0xff);
        buf[0x14] = (unsigned char)((v1 >> 16) & 0xff);
        buf[0x15] = (unsigned char)((v1 >> 24) & 0xff);
      }
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same decode entry as the reference harness. */
  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: re-encode. encode_preR13_entities iterates the object vector
     populated above, trusting counts/sizes the decode read from the file.
     Drive the parsed state through the encoder before returning. */
  {
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    /* Keep the same (preR13) target version as the source so the encoder
       takes the encode_preR13_entities branch rather than an R13+ path. */
    bit_chain_set_version (&out_dat, &dat);
    out_dat.version = dwg.header.version;
    out_dat.from_version = dwg.header.from_version;

    (void)dwg_encode (&dwg, &out_dat);

    if (out_dat.chain && out_dat.chain != buf)
      free (out_dat.chain);
  }

  dwg_free (&dwg);
  free (buf);
  return 0;
}