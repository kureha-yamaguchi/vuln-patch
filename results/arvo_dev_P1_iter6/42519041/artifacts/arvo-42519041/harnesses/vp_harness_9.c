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

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

static uint32_t
le32 (const unsigned char *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/* Probe the bit readers (bit_read_B consumers) at a position that the
   R13-R2000 section-locator check (address + size <= dat->size) lets
   through: the section start and the section end, which may equal size. */
static void
probe_bitreaders_at (const unsigned char *buf, size_t size, unsigned long pos,
                     unsigned char sel)
{
  Bit_Chain c;
  double x, y, z;
  memset (&c, 0, sizeof (c));
  c.chain = (unsigned char *)buf;
  c.size = size;
  c.version = R_2000;
  c.from_version = R_2000;
  if (pos > size)
    return;

  c.byte = pos; c.bit = 0;
  (void)bit_read_3B (&c);

  c.byte = pos; c.bit = 0;
  (void)bit_read_BT (&c);

  c.byte = pos; c.bit = 0;
  (void)bit_read_BLL (&c);

  c.byte = pos; c.bit = 0;
  bit_read_BE (&c, &x, &y, &z);

  {
    unsigned long nbits = (unsigned long)(sel & 0x3f) + 1;
    BITCODE_TF t;
    c.byte = pos; c.bit = 0;
    t = bit_read_bits (&c, nbits);
    if (t)
      free (t);
  }
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  unsigned char *copy;
  unsigned long maxend = 0;
  uint32_t numsections = 0;
  uint32_t j;

  if (size < 0x19 || size > (1u << 22))
    return 0;

  /* exact-size heap copy so any off-by-one read is visible to ASan */
  copy = (unsigned char *)malloc (size);
  if (!copy)
    return 0;
  memcpy (copy, data, size);

  /* 1) Section-locator records at 0x15, as decode_R13_R2000 sees them */
  numsections = le32 (data + 0x15);
  if (!numsections)
    numsections = 6;
  if (numsections >= 3 && numsections <= 10)
    {
      for (j = 0; j < numsections; j++)
        {
          size_t off = 0x19 + (size_t)j * 9;
          uint32_t addr, ssize;
          unsigned long end;
          if (off + 9 > size)
            break;
          addr = le32 (data + off + 1);
          ssize = le32 (data + off + 5);
          end = (unsigned long)addr + (unsigned long)ssize;
          if (end > size)
            break; /* library rejects here too */
          if (end > maxend)
            maxend = end;
          /* drive the bit readers at section start and at section end */
          probe_bitreaders_at (copy, size, addr, data[off]);
          probe_bitreaders_at (copy, size, end, data[off]);
        }
    }

  /* 2) In-harness R2000 container: force AC1015 magic, truncate the buffer
        to the furthest section end the locator claims, so the
        address+size <= dat->size check passes exactly at the edge. */
  {
    size_t n = size;
    unsigned char *syn;
    if (maxend >= 58 && maxend <= size)
      n = (size_t)maxend;
    syn = (unsigned char *)malloc (n);
    if (syn)
      {
        memcpy (syn, data, n);
        memcpy (syn, "AC1015", 6);
        memset (&dwg, 0, sizeof (dwg));
        memset (&dat, 0, sizeof (dat));
        dat.chain = syn;
        dat.size = n;
        (void)dwg_decode (&dat, &dwg);
        dwg_free (&dwg);
        free (syn);
      }
  }
  free (copy);

  /* 3) Anchor: same bytes-to-API mapping as the reference harness */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }
  return 0;
}