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

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size);

/* Walk a tightly-sized heap copy of the input with bit_read_4BITS near the
   fuzzer-chosen truncation point. Oracle: 4BITS must equal four sequential
   single-bit reads from the same position, and must fit in 4 bits. */
static void
walk_4bits (unsigned char *buf, size_t cut, unsigned long startbit)
{
  Bit_Chain c;
  int iter;

  memset (&c, 0, sizeof (c));
  c.chain = buf;
  c.size = cut;
  c.byte = startbit >> 3;
  c.bit = (unsigned char)(startbit & 7);

  for (iter = 0; iter < 48; iter++)
    {
      unsigned long sbyte = c.byte;
      unsigned char sbit = c.bit;
      unsigned long ebyte_a, ebyte_b;
      unsigned char ebit_a, ebit_b;
      unsigned int v, w;
      BITCODE_B b0, b1, b2, b3;

      v = (unsigned int)bit_read_4BITS (&c);
      ebyte_a = c.byte;
      ebit_a = c.bit;

      c.byte = sbyte;
      c.bit = sbit;
      b0 = bit_read_B (&c);
      b1 = bit_read_B (&c);
      b2 = bit_read_B (&c);
      b3 = bit_read_B (&c);
      w = ((unsigned)b0 << 3) | ((unsigned)b1 << 2) | ((unsigned)b2 << 1)
          | (unsigned)b3;
      ebyte_b = c.byte;
      ebit_b = c.bit;

      if (v > 15)
        {
          fprintf (stderr, "[oracle:4bits-range] value %u > 15\n", v);
          abort ();
        }
      if (v != w)
        {
          fprintf (stderr,
                   "[oracle:4bits-eq] 4BITS=%u but 4xB=%u at %lu.%u size %lu\n",
                   v, w, sbyte, (unsigned)sbit, (unsigned long)cut);
          abort ();
        }
      if (ebyte_a != ebyte_b || ebit_a != ebit_b)
        {
          fprintf (stderr, "[oracle:4bits-pos] position mismatch %lu.%u vs %lu.%u\n",
                   ebyte_a, (unsigned)ebit_a, ebyte_b, (unsigned)ebit_b);
          abort ();
        }
      if (c.byte >= cut)
        break;
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  unsigned char *buf = NULL;
  size_t cut = 0;

  if (size < 4)
    return 0;

  /* Fuzzer-owned truncation point and back-off, taken from the tail bytes
     so the leading bytes (magic/header) stay exactly as in the PoC. */
  {
    unsigned int tail = (unsigned int)data[size - 1]
                        | ((unsigned int)data[size - 2] << 8);
    unsigned int back = data[size - 3];
    unsigned long startbit;

    cut = 1 + (tail % size); /* 1..size */
    buf = (unsigned char *)malloc (cut);
    if (!buf)
      return 0;
    memcpy (buf, data, cut);
    startbit = (unsigned long)cut * 8UL;
    startbit = startbit > back ? startbit - back : 0;

    /* New route: the 4BITS helper over a buffer ending exactly at cut. */
    walk_4bits (buf, cut, startbit);
    /* and from the very beginning of the stream too (header area) */
    walk_4bits (buf, cut, (unsigned long)(back & 0x3f));
  }

  /* Anchor: same bytes->API mapping as the reference harness. */
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }

  /* Variant container: force the R2000 dialect onto the truncated copy so the
     header-vars spec (and any 4BITS fields) run up to the fuzzer's cut. */
  if (cut >= 58 && size >= 58)
    {
      memcpy (buf, "AC1015", 6);
      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = buf;
      dat.size = cut;
      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }

  free (buf);
  return 0;
}