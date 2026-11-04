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

/* decode_r11_auxheader is an uncovered sibling entry in the same region;
   declared in decode.h (project internal header included above). If not,
   declare it here to open the route. */
extern int decode_r11_auxheader (Bit_Chain *restrict dat,
                                 Dwg_Data *restrict dwg);

/* The PreR13 header.spec places blocks_/extras_ start/size fields in the
   header area after the AC magic. We don't re-encode the file; we keep the
   PoC's bytes-to-API mapping (feed the whole buffer to dwg_decode via a
   Bit_Chain) and only *poke* the controlling header fields in place so the
   fuzzer can steer the EXTRAS section past the buffer end. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* Need enough to pass dwg_decode's size gates (>=58, and decode_preR13
     wants dat->size >= 0x1f0 to reach header variables / entities). */
  if (size < 0x200)
    return 0;

  /* Must look like a DWG so the reference mapping (dwg_decode) is used. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Own copy so we can poke controlling header fields in place without
     mutating libFuzzer's buffer; keep exact byte-to-API mapping otherwise. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Carve the controlling EXTRAS field values from the tail of the input,
     and overwrite the header's extras_start/extras_size region so the
     EXTRAS section computation (extras_end = extras_start + extras_size)
     produces an oversized, unclamped copy length.

     The PreR13 header reads blocks/extras start/size shortly after dat->byte
     = 0x06 via header.spec. We place attacker-controlled 32-bit values into
     the header window (bytes 0x14..0x24), which is where blocks/extras
     start/size live for AC1.x headers. We do NOT clamp them. */
  {
    /* four little-endian RL values pulled from the fuzz tail */
    uint32_t v_blocks_start = (uint32_t)data[size - 16]
                              | ((uint32_t)data[size - 15] << 8)
                              | ((uint32_t)data[size - 14] << 16)
                              | ((uint32_t)data[size - 13] << 24);
    uint32_t v_blocks_size = (uint32_t)data[size - 12]
                             | ((uint32_t)data[size - 11] << 8)
                             | ((uint32_t)data[size - 10] << 16)
                             | ((uint32_t)data[size - 9] << 24);
    uint32_t v_extras_start = (uint32_t)data[size - 8]
                              | ((uint32_t)data[size - 7] << 8)
                              | ((uint32_t)data[size - 6] << 16)
                              | ((uint32_t)data[size - 5] << 24);
    uint32_t v_extras_size = (uint32_t)data[size - 4]
                             | ((uint32_t)data[size - 3] << 8)
                             | ((uint32_t)data[size - 2] << 16)
                             | ((uint32_t)data[size - 1] << 24);

    /* Poke into the header window so decode_preR13's header.spec reads them.
       Offsets chosen inside the early header area (post-magic, < 0x5e). */
    size_t off_bs = 0x14, off_bz = 0x18, off_es = 0x1c, off_ez = 0x20;
    if (off_ez + 4 <= size)
      {
        memcpy (buf + off_bs, &v_blocks_start, 4);
        memcpy (buf + off_bz, &v_blocks_size, 4);
        memcpy (buf + off_es, &v_extras_start, 4);
        memcpy (buf + off_ez, &v_extras_size, 4);
      }
  }

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchor: same bytes-to-API mapping as the reference harness. This drives
     dwg_decode -> decode_preR13 -> decode_preR13_section(SECTION_EXTRAS)
     -> decode_preR13_entities with EXTRAS_SECTION_INDEX and the oversized
     extras_size we poked, exercising the unclamped copy loop for H2. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* New route into the region not taken by accepted harnesses:
     re-walk the r11 auxheader against the same parsed state. This reuses the
     file-supplied section offsets/counts the same way, another unclamped read
     path in the pre-R13 decoder. Reset the cursor first. */
  {
    Bit_Chain aux = dat;
    aux.byte = 0;
    aux.bit = 0;
    (void)decode_r11_auxheader (&aux, &dwg);

    /* Oracle: after a successful decode, the recorded entity/extras section
       bounds must lie within the actual buffer. A correct implementation
       that clamps to dat->size can never record a section end beyond the
       buffer. If it does, the copy length used by decode_preR13_entities was
       trusted unclamped -- the sibling condition. */
    {
      uint32_t es = dwg.header.entities_start;
      uint32_t ee = dwg.header.entities_end;
      uint32_t xs = dwg.header.extras_start;
      uint32_t xz = dwg.header.extras_size;
      /* extras_end as computed in decode_preR13 (after &0xffffff mask) */
      uint32_t xz_masked = (xz > 0xffffff) ? (xz & 0xffffff) : xz;
      uint32_t xe = xs + xz_masked;

      if (ee > es && (size_t)ee > dat.size)
        {
          fprintf (stderr,
                   "[oracle:prer13-entities-end-oob] entities_end=%u > "
                   "dat.size=%zu (start=%u)\n",
                   ee, dat.size, es);
          abort ();
        }
      if (xe > xs && (size_t)xe > dat.size)
        {
          fprintf (stderr,
                   "[oracle:prer13-extras-end-oob] extras_end=%u > "
                   "dat.size=%zu (start=%u size=%u)\n",
                   xe, dat.size, xs, xz_masked);
          abort ();
        }
    }
  }

  dwg_free (&dwg);
  free (buf);
  return 0;
}