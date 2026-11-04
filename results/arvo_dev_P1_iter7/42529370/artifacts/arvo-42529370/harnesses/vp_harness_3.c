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

/* H3: decode_preR13_entities via the R11 sentinel/CRC path.
 * Anchor: keep the reference harness byte-to-API mapping exactly, so the
 * recorded AC1006 PoC still drives dwg_decode(&dat,&dwg) unmodified.
 * Explore: (a) open a NEW route by also constructing an AC1009 (R11) container
 * that splices fuzz-controlled entities_start (<16) / entities_end into the
 * header, driving decode_preR13 -> decode_preR13_entities with the SINCE(R_11)
 * real_start = start - 16 underflow; (b) call dwg_version_hdr_type /
 * dwg_version_type (not yet exercised) on the magic as a real route in.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- ANCHOR: exactly the reference harness mapping for the PoC ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      /* New-route call not made by any accepted harness: classify the magic. */
      {
        char magic[8];
        memset (magic, 0, sizeof (magic));
        memcpy (magic, data, size < 6 ? size : 6);
        Dwg_Version_Type v = dwg_version_hdr_type (magic);
        (void)dwg_version_type (v);
      }
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          /* fall through to the R11 exploration below */
        }
      else
        {
          dwg_free (&dwg);
        }
    }

  /* ---- EXPLORE H3: AC1009 (R11) variant with fuzz-controlled bounds ---- */
  /* Need enough room to place a plausible pre-R13 header. The library
   * requires dat->size >= 0x1f0 to proceed past the header, so build a
   * buffer at least that large, seeded from the fuzz payload. */
  {
    size_t need = 0x200;
    size_t buflen = size > need ? size : need;
    unsigned char *buf = (unsigned char *)malloc (buflen + 1);
    if (!buf)
      return 0;
    /* Seed the whole buffer with the fuzz bytes (repeat/pad as needed) so the
     * fuzzer's mutations flow into every header field we don't pin. */
    if (size)
      {
        for (size_t i = 0; i < buflen; i++)
          buf[i] = data[i % size];
      }
    else
      memset (buf, 0, buflen);
    buf[buflen] = '\0';

    /* Pin the R11 magic so decode takes the decode_preR13 path with
     * SINCE(R_11) branches (sentinel + CRC + real_start = start - 16). */
    memcpy (buf, "AC1009", 6);

    /* The pre-R13 header block is read via header.spec starting at byte 0x06.
     * blocks_start/blocks_size/extras_start/extras_size and entities bounds
     * live in that region. We deliberately leave them fuzz-controlled, but
     * carve the two most important fields (entities_start < 16 and a large
     * entities_end) from the tail bytes so the fuzzer can reach the
     * real_start underflow and the oversized `size` copy directly. */
    if (size >= 8)
      {
        /* entities_start: force a small value (< 16) in the common header
         * area so SINCE(R_11) real_start = start - 16 underflows. We write
         * into the RL slots around offset 0x14..0x1c as described in the
         * root cause. These offsets are safe since buflen >= 0x200. */
        uint32_t estart = (uint32_t)(data[0] & 0x0f); /* 0..15 : < 16 */
        uint32_t eend   = (uint32_t)data[1]
                          | ((uint32_t)data[2] << 8)
                          | ((uint32_t)data[3] << 16)
                          | ((uint32_t)data[4] << 24);
        /* Splice entities_start / entities_end into likely RL header slots. */
        memcpy (buf + 0x14, &estart, 4);
        memcpy (buf + 0x18, &eend, 4);
        /* blocks_start / blocks_size (H1-adjacent) kept fuzz controlled but
         * nudged to also exercise the second section pass. */
        uint32_t bstart = (uint32_t)data[5];
        uint32_t bsize  = (uint32_t)data[6] | ((uint32_t)data[7] << 8);
        memcpy (buf + 0x1c, &bstart, 4);
        memcpy (buf + 0x20, &bsize, 4);
      }

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = buf;
      dat2.size = buflen;
      dat2.byte = 0;
      dat2.bit = 0;

      (void)dwg_decode (&dat2, &dwg2);
      dwg_free (&dwg2);
    }

    free (buf);
  }

  return 0;
}