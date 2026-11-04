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

extern int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* R13-R2000 file header layout (see header.spec / decode_R13_R2000):
 *   0x00 "AC1015"
 *   0x06 5x RC zero, RC is_maint, RC zero_one_or_three
 *   0x0d RL thumbnail_address, RC dwg_version, RC maint_version, RS codepage
 *   0x15 RL numsections
 *   0x19 numsections * { RC number, RL address, RL size }
 *   then RS crc, then 16-byte HEADER_END sentinel
 */
#define NUMSECT 6
#define LOC_START 0x19
#define CRC_POS (LOC_START + NUMSECT * 9)
#define SENT_POS (CRC_POS + 2)
#define HDR_LEN (SENT_POS + 16)

static void
put_rl (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Build an AC1015 container with numsections == 6 so decode_R13_R2000
 * takes the AuxHeader branch. section[5] (AuxHeader) is placed so that
 * address + size == file size; the fuzzer owns its bytes and its size. */
static void
run_r2000_auxheader (const uint8_t *data, size_t size)
{
  size_t plen = size;
  size_t total = HDR_LEN + plen;
  unsigned char *buf;
  unsigned char *sent;
  uint32_t aux_len, aux_addr;
  int i;
  Bit_Chain dat;
  Dwg_Data dwg;
  int err;

  if (size < 8 || total > 0x7fffffff)
    return;
  buf = (unsigned char *)calloc (1, total);
  if (!buf)
    return;

  memcpy (buf, "AC1015", 6);
  /* 0x06..0x0a zero_5, 0x0b is_maint */
  buf[0x0c] = 1; /* zero_one_or_three */
  /* thumbnail address: fuzzer-chosen location in the payload */
  put_rl (&buf[0x0d], (uint32_t)(HDR_LEN + ((size_t)data[2] * plen) / 256));
  buf[0x11] = 0x17;
  buf[0x12] = data[3];
  buf[0x13] = 30;
  buf[0x14] = 0;
  put_rl (&buf[0x15], NUMSECT);

  /* AuxHeader size: full 16-bit range from the input, folded into the
   * payload so that address + size == total (the scaffold). */
  aux_len = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
  if (aux_len > plen)
    aux_len = (uint32_t)(aux_len % (plen + 1));
  aux_addr = (uint32_t)(total - aux_len);

  for (i = 0; i < NUMSECT; i++)
    {
      unsigned char *rec = &buf[LOC_START + i * 9];
      uint32_t addr, sz;
      if (i == 5)
        {
          addr = aux_addr;
          sz = aux_len;
        }
      else
        {
          uint8_t sel = data[(4 + i) % size];
          addr = (uint32_t)(HDR_LEN + ((size_t)sel * plen) / 256);
          sz = addr <= aux_addr ? aux_addr - addr : 0;
          if (i == 0 && sz == 0)
            {
              addr = HDR_LEN;
              sz = aux_addr - HDR_LEN;
            }
        }
      rec[0] = (unsigned char)i;
      put_rl (&rec[1], addr);
      put_rl (&rec[5], sz);
    }

  {
    uint16_t crc = bit_calc_CRC (0xC0C1, buf, CRC_POS);
    buf[CRC_POS] = (unsigned char)(crc & 0xff);
    buf[CRC_POS + 1] = (unsigned char)(crc >> 8);
  }
  sent = dwg_sentinel (DWG_SENTINEL_HEADER_END);
  if (sent)
    memcpy (&buf[SENT_POS], sent, 16);

  memcpy (&buf[HDR_LEN], data, plen);

  memset (&dat, 0, sizeof (dat));
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;

  err = dwg_decode (&dat, &dwg);
  if (err < DWG_ERR_CRITICAL)
    {
      BITCODE_RL bmpsize = 0;
      unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
      if (bmp && bmpsize)
        {
          volatile unsigned char c = bmp[0];
          (void)c;
        }
    }
  dwg_free (&dwg);
  free (buf);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int err;

  /* New route first: synthesized R2000 container with AuxHeader at EOF. */
  run_r2000_auxheader (data, size);

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  memset (&dat, 0, sizeof (dat));
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      err = dwg_decode (&dat, &dwg);
      if (err < DWG_ERR_CRITICAL)
        {
          BITCODE_RL bmpsize = 0;
          unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
          if (bmp && bmpsize)
            {
              volatile unsigned char c = bmp[0];
              (void)c;
            }
        }
      dwg_free (&dwg);
    }
  return 0;
}