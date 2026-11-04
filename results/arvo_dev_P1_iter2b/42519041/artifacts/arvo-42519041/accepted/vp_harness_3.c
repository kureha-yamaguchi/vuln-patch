#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

static void
init_chain (Bit_Chain *c, const uint8_t *data, size_t size)
{
  memset (c, 0, sizeof (*c));
  c->chain = (unsigned char *)data;
  c->size = size;
  c->version = R_2000;
  c->from_version = R_2000;
}

/* Drive the raw bit-level readers at the tail of the buffer: the root cause
   is a reader trusting dat->size / position bookkeeping near the end. */
static void
tail_sweep (const uint8_t *data, size_t size)
{
  Bit_Chain c;
  unsigned long total = (unsigned long)size * 8;
  unsigned long back;

  for (back = 1; back <= 72 && back <= total; back += 7)
    {
      BITCODE_TF tf;
      BITCODE_TV tv;
      unsigned long nbits;

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_RC (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_RS (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_RL (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_BS (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_BL (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_MC (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_UMC (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      (void)bit_read_MS (&c);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      nbits = back + (data[size - 1] & 0x1f);
      tf = bit_read_bits (&c, nbits);
      if (tf)
        free (tf);

      init_chain (&c, data, size);
      bit_set_position (&c, total - back);
      tv = bit_read_TV (&c);
      if (tv)
        free (tv);
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  Bit_Chain pre;
  int error;

  if (size < 8)
    return 0;

  /* Oracle: byte-aligned raw readers must agree with the bytes themselves. */
  init_chain (&pre, data, size);
  {
    BITCODE_RC rc = bit_read_RC (&pre);
    if (rc != data[0])
      {
        fprintf (stderr, "[oracle:rc] bit_read_RC %u != byte %u\n",
                 (unsigned)rc, (unsigned)data[0]);
        abort ();
      }
  }
  init_chain (&pre, data, size);
  {
    BITCODE_RL rl = bit_read_RL (&pre);
    uint32_t exp = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    if ((uint32_t)rl != exp)
      {
        fprintf (stderr, "[oracle:rl] bit_read_RL %08x != LE bytes %08x\n",
                 (unsigned)rl, (unsigned)exp);
        abort ();
      }
  }

  /* Version detection through the public helper, same as dwg_decode does. */
  {
    char magic[8];
    memcpy (magic, data, 6);
    magic[6] = '\0';
    magic[7] = '\0';
    (void)dwg_version_hdr_type (magic);
  }

  /* Header CRC + sentinel search over the whole input, as decode_R13_R2000. */
  if (size > 0x15)
    {
      init_chain (&pre, data, size);
      (void)bit_calc_CRC (0xC0C1, pre.chain, (long)(size > 0x80 ? 0x80 : size));
      pre.byte = 0x15;
      (void)bit_search_sentinel (&pre, dwg_sentinel (DWG_SENTINEL_HEADER_END));
    }

  tail_sweep (data, size);

  /* Same mapping as the reference harness: raw bytes -> dwg_decode. */
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      error = dwg_decode (&dat, &dwg);
      if (error < DWG_ERR_CRITICAL)
        {
          BITCODE_RL bmpsize = 0;
          (void)dwg_bmp (&dwg, &bmpsize);
        }
      dwg_free (&dwg);
    }
  return 0;
}