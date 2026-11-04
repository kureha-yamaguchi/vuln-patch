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

/* H1: drive decode_preR13_entities via the BLOCKS/EXTRAS section path.
 *
 * Route: in-memory buffer -> dwg_decode -> decode_preR13 ->
 *        decode_preR13_section(SECTION_BLOCK/SECTION_EXTRA) ->
 *        decode_preR13_entities(BLOCKS_SECTION_INDEX/EXTRAS_SECTION_INDEX)
 *
 * The PoC's AC1006 is pre-R_2_0b for the entities path, but decode_preR13
 * still computes blocks_start/blocks_size and extras_start/extras_size from
 * header fields and builds blocks_end = blocks_start + blocks_size without
 * checking against dat->size. We give libFuzzer ownership of those header
 * fields so blocks_end/extras_end can exceed the buffer, which is the same
 * unvalidated-size assumption at a different entity_section argument.
 *
 * We keep the (data,size) -> dwg_decode mapping identical to the reference
 * harness: raw bytes become the in-memory DWG chain, no re-encoding. We only
 * splice fixed container bytes into a scratch buffer so the fuzzer starts
 * inside the right dialect, and carve the controlling header fields explicitly
 * from the fuzz bytes (unclamped, full range).
 */

/* Header var offsets (preR13 header.spec starts decoding at dat->byte = 0x06).
 * blocks_start / blocks_size / extras_start / extras_size live in the DWG
 * header area. Rather than guess exact spec offsets, we let the fuzzer control
 * them through the raw header bytes: we build a container of >= 0x1f0 bytes,
 * copy the fuzz payload over most of it, and keep only the magic fixed. The
 * library then parses blocks_start/blocks_size etc. from fuzzer-owned bytes. */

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

  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* NEW ROUTE work on the fixed build: exercise block control / fixup
       * sibling APIs on the decoded (preR13) object graph. These are not in
       * the already-called set and walk the same BLOCKS entity structures. */
      Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
      (void)bc;
      Dwg_Object *ms = dwg_model_space_object (&dwg);
      (void)ms;
      (void)dwg_fixup_BLOCKS_entities (&dwg);
    }

  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need a container large enough to pass the preR13 size gate (>= 0x1f0). */
  const size_t MINSZ = 0x1f0 + 64;
  size_t buflen;
  uint8_t *buf;

  if (size < 32)
    return 0;

  buflen = size;
  if (buflen < MINSZ)
    buflen = MINSZ;

  buf = (uint8_t *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, buflen); /* ' ' fill like the recorded PoC padding */

  /* Copy the fuzz payload across the container. This preserves the reference
   * harness's bytes-to-API mapping: the raw bytes drive dwg_decode. The PoC
   * seeds directly here (its first bytes are the magic + header). */
  memcpy (buf, data, size);

  /* Pin the magic to a preR13 code so dwg_version_hdr_type selects the
   * decode_preR13 path (AC1006 = R_11; later-reaching blocks/extras branches
   * run because R_2_0b <= version). Keep it fixed so the fuzzer starts inside
   * the right dialect instead of rediscovering it. */
  memcpy (buf, "AC1006", 6);

  /* Carve controlling header fields explicitly from the tail of the fuzz
   * bytes and splice them into the DWG header region so blocks_end/extras_end
   * can exceed dat->size. We write 32-bit LE values into plausible header
   * slots within the fixed-structure header area (dat->byte starts at 0x06 for
   * header.spec). Give libFuzzer the whole range — do NOT clamp to in-bounds.
   *
   * The blocks/extras start+size fields in the preR13 header live in the
   * leading header variable block. We place fuzzer-chosen 32-bit values at a
   * spread of offsets inside [0x06, 0x60) so at least one lands on the
   * blocks_start/blocks_size/extras_start/extras_size vars regardless of exact
   * spec layout. */
  {
    /* four fuzzer-owned 32-bit values from the carved region */
    uint32_t v[4];
    size_t base = (size >= 16) ? size - 16 : 0;
    for (int i = 0; i < 4; i++)
      {
        size_t off = base + (size_t)i * 4;
        uint32_t x = 0;
        if (off + 4 <= size)
          {
            x = (uint32_t)data[off]
                | ((uint32_t)data[off + 1] << 8)
                | ((uint32_t)data[off + 2] << 16)
                | ((uint32_t)data[off + 3] << 24);
          }
        else
          {
            x = 0xffffffu; /* masked-large size default */
          }
        v[i] = x;
      }

    /* Scatter these across the header-variable area. Offsets chosen inside the
     * region that decode_preR13 reads for blocks/extras start+size. We write a
     * small grid so the controlling fields receive large, overflow-inducing
     * values while leaving the magic and the size-gate region intact. */
    static const size_t slots[] = { 0x0e, 0x12, 0x16, 0x1a,
                                    0x1e, 0x22, 0x26, 0x2a };
    for (size_t s = 0; s < sizeof (slots) / sizeof (slots[0]); s++)
      {
        size_t off = slots[s];
        if (off + 4 <= buflen)
          {
            uint32_t x = v[s & 3];
            buf[off + 0] = (uint8_t)(x & 0xff);
            buf[off + 1] = (uint8_t)((x >> 8) & 0xff);
            buf[off + 2] = (uint8_t)((x >> 16) & 0xff);
            buf[off + 3] = (uint8_t)((x >> 24) & 0xff);
          }
      }
  }

  buf[buflen] = '\0';

  run_decode (buf, buflen);

  free (buf);
  return 0;
}