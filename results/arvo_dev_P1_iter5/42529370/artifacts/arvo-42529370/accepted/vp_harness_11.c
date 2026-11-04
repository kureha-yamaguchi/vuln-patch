#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* pre-R13 dialects that take the SINCE(R_2_0b) blocks/extras computation */
static const char *const preR13_magics[] = {
  "AC1006", "AC1009", "AC1004", "AC1003",
  "AC1002", "AC1001", "AC2.10", "AC1.50",
};

static void
put_rl (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

static uint32_t
get_rl (const unsigned char *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static int
decode_buf (unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int err;

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = len;
  err = dwg_decode (&dat, &dwg);
  dwg_free (&dwg);
  return err;
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  if (size < 64)
    return 0;

  /* ---- 1) H4 variant: pre-R13 container with fuzzer-owned
          blocks_start/blocks_size/extras_start/extras_size ---- */
  {
    const unsigned char *tail = data + size - 17; /* 16 bytes RLs + 1 sel */
    unsigned sel = tail[16] % (sizeof (preR13_magics) / sizeof (preR13_magics[0]));
    uint32_t blocks_start = get_rl (tail + 0);
    uint32_t blocks_size = get_rl (tail + 4);
    uint32_t extras_start = get_rl (tail + 8);
    uint32_t extras_size = get_rl (tail + 12);
    size_t vlen = size < 0x1f0 + 0x10 ? 0x1f0 + 0x10 : size;
    unsigned char *vbuf = (unsigned char *)malloc (vlen);
    if (vbuf)
      {
        memset (vbuf, 0, vlen);
        memcpy (vbuf, data, size);
        memcpy (vbuf, preR13_magics[sel], 6);
        /* header.spec fields after the entities range (R_2_0b+) */
        put_rl (vbuf + 0x1c, blocks_start);
        put_rl (vbuf + 0x20, blocks_size);
        put_rl (vbuf + 0x24, extras_start);
        put_rl (vbuf + 0x28, extras_size);

        /* New route: header CRC check over the pre-R13 header block,
           as decode_preR13 does for R_11 (seed 0xC0C1). */
        {
          Bit_Chain cdat;
          size_t pos = 0x5e + (tail[16] % 0x80);
          memset (&cdat, 0, sizeof (cdat));
          cdat.chain = vbuf;
          cdat.size = vlen;
          if (pos + 2 < vlen)
            {
              cdat.byte = pos;
              cdat.bit = 0;
              (void)bit_check_CRC (&cdat, 0, 0xC0C1);
            }
        }

        {
          int e1 = decode_buf (vbuf, vlen);
          /* metamorphic: decoding is deterministic on identical input */
          if (e1 < DWG_ERR_CRITICAL)
            {
              int e2 = decode_buf (vbuf, vlen);
              if (e1 != e2)
                {
                  fprintf (stderr,
                           "[oracle:preR13-determinism] dwg_decode returned "
                           "%d then %d on identical buffer\n",
                           e1, e2);
                  abort ();
                }
            }
        }
        free (vbuf);
      }
  }

  /* ---- 2) anchor: original bytes, same mapping as the reference ---- */
  if (data[0] == 'A' && data[1] == 'C')
    {
      unsigned char *copy = (unsigned char *)malloc (size);
      if (!copy)
        return 0;
      memcpy (copy, data, size);
      (void)decode_buf (copy, size);
      free (copy);
    }
  return 0;
}