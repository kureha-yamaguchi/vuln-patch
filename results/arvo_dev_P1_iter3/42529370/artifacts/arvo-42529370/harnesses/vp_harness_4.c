#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * H1 harness: drive the preR13 decoder past the ENTITIES section and into
 * decode_preR13_section(SECTION_BLOCK) -> decode_preR13_entities with
 * entity_section = BLOCKS_SECTION_INDEX.
 *
 * The whole fuzz input is the DWG file (so recorded PoCs stay valid seeds).
 * The preR13 file header (offsets 0x14..0x2b) holds
 *   entities_start, entities_end, blocks_start, blocks_size,
 *   extras_start, extras_size   (all RL, little endian)
 * blocks_start / blocks_size are left exactly as the fuzzer wrote them
 * (full range, never clamped).  The entities section is neutralised
 * (entities_end := entities_start) so the decoder does not stop in the
 * entities copy and actually reaches the blocks entities copy.  For R11+
 * the header CRC is recomputed with the project's bit_calc_CRC so the
 * decoder sees a consistent header before the blocks section.
 */

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

static uint32_t
rd_le32 (const unsigned char *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void
wr_le32 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  char magic[8];
  Dwg_Version_Type ver;
  int error;

  if (size < 0x1f0 || size > (1u << 22))
    return 0;
  if (data[0] != 'A' || data[1] != 'C')
    return 0;

  memcpy (magic, data, 6);
  magic[6] = '\0';
  ver = dwg_version_hdr_type (magic);
  /* Only the preR13 path that has a blocks section */
  if (!ver || ver < R_2_0b || ver >= R_13b1)
    return 0;

  buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  {
    uint32_t entities_start = rd_le32 (buf + 0x14);
    /* blocks_start = rd_le32 (buf + 0x1c), blocks_size = rd_le32 (buf + 0x20)
       are deliberately untouched: those are the fuzz-controlled values
       that the BLOCKS copy trusts. */

    /* Neutralise entities section so decode proceeds to the BLOCKS one. */
    wr_le32 (buf + 0x18, entities_start);

    /* R11+: header CRC sits right before the 16-byte entities sentinel.
       Recompute it over [0, crc_pos) so the decoder accepts the header. */
    if (ver >= R_11 && entities_start >= 18)
      {
        size_t crc_pos = (size_t)entities_start - 18;
        if (crc_pos >= 0x5e && crc_pos + 2 <= size)
          {
            uint16_t crc = bit_calc_CRC (0xC0C1, buf, crc_pos);
            buf[crc_pos] = (unsigned char)(crc & 0xff);
            buf[crc_pos + 1] = (unsigned char)((crc >> 8) & 0xff);
          }
      }
  }

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;

  error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL && dwg.object && dwg.num_objects)
    {
      /* Walk the decoded block table, which the blocks section filled. */
      Dwg_Object_BLOCK_CONTROL *ctrl = dwg_block_control (&dwg);
      if (ctrl && ctrl->entries)
        {
          BITCODE_BS i;
          for (i = 0; i < ctrl->num_entries; i++)
            {
              Dwg_Object_Ref *ref = ctrl->entries[i];
              if (ref)
                {
                  Dwg_Object *o = dwg_ref_object (&dwg, ref);
                  if (o && o->index >= dwg.num_objects)
                    {
                      fprintf (stderr,
                               "[oracle:blkref-index] block ref resolves to "
                               "object index %u >= num_objects %u\n",
                               (unsigned)o->index,
                               (unsigned)dwg.num_objects);
                      abort ();
                    }
                }
            }
        }
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}