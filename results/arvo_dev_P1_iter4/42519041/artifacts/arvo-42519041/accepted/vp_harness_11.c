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

/* R2004 scaffold: force the R_2004 dialect ('AC1018') so dwg_decode takes the
 * VERSION(R_2004) -> decode_R2004 -> read_2004_section_header ->
 * dwg_decode_header_variables route (H2), instead of the PoC's R13-R2000 path.
 *
 * NEW ROUTE: before/after that, drive the same fuzz bytes directly through the
 * sibling bit readers that CALL bit_read_B and are in the uncovered list
 * (bit_read_bits, bit_read_3B, bit_read_BLL, bit_read_BT, bit_copy_chain).
 * These exercise the same CHK_OVERFLOW-only-at-offset-0 root cause from reader
 * frames no accepted harness touches. */

static void exercise_bit_readers (const uint8_t *data, size_t size)
{
  if (!size)
    return;

  /* Build a Bit_Chain over a private copy so the library-owned PoC chain is
     untouched. Position the cursor near the end so multi-bit reads straddle
     the buffer edge -- the same sibling-overflow condition. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return;
  memcpy (buf, data, size);

  /* bit_read_3B: reads up to 3 bits via bit_read_B near the end */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = buf;
    d.size = size;
    d.byte = size ? (size - 1) : 0;
    d.bit = 5;
    d.version = R_2004;
    d.from_version = R_2004;
    (void)bit_read_3B (&d);
  }

  /* bit_read_BT: boolean-prefixed, reads via bit_read_B past edge */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = buf;
    d.size = size;
    d.byte = size ? (size - 1) : 0;
    d.bit = 7;
    d.version = R_2004;
    d.from_version = R_2004;
    (void)bit_read_BT (&d);
  }

  /* bit_read_BLL: variable-length bit read fed by bit_read_B */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = buf;
    d.size = size;
    d.byte = size ? (size - 1) : 0;
    d.bit = 1;
    d.version = R_2004;
    d.from_version = R_2004;
    (void)bit_read_BLL (&d);
  }

  /* bit_read_bits: carve a bit-count from the first bytes so the fuzzer can
     steer a read that overruns the buffer via bit_read_B. */
  {
    unsigned long bits = 0;
    if (size >= 2)
      bits = ((unsigned long)data[0] << 3) | (data[1] & 7);
    else
      bits = data[0];
    /* keep it bounded but still able to exceed remaining bits */
    bits &= 0xffff;
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = buf;
    d.size = size;
    d.byte = 0;
    d.bit = 0;
    d.version = R_2004;
    d.from_version = R_2004;
    BITCODE_TF tf = bit_read_bits (&d, bits);
    if (tf)
      free (tf);
  }

  /* bit_copy_chain: copies a bit-run via bit_read_B into a fresh dat */
  {
    Bit_Chain src;
    Bit_Chain dst;
    memset (&src, 0, sizeof (src));
    memset (&dst, 0, sizeof (dst));
    src.chain = buf;
    src.size = size;
    src.byte = 0;
    src.bit = 0;
    src.version = R_2004;
    src.from_version = R_2004;
    /* Give dst a chain large enough that the copy loop runs; bit_copy_chain
       reads from src via bit_read_B and can overrun src when src is short. */
    dst.size = size + 16;
    dst.chain = (unsigned char *)calloc (1, dst.size);
    if (dst.chain)
      {
        dst.byte = 0;
        dst.bit = 0;
        dst.version = R_2004;
        dst.from_version = R_2004;
        /* bit_copy_chain copies dst->size - dst->byte bytes worth; drive it */
        bit_copy_chain (&dst, &src);
        free (dst.chain);
      }
  }

  free (buf);
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  static int inited = 0;
  if (!inited)
    {
      inited = 1;
    }

  if (size < 58)
    return 0;

  /* --- NEW ROUTE part A: drive the raw bytes through the sibling bit readers
     that call bit_read_B (uncovered functions), probing the same root cause
     from reader frames no accepted harness walks. --- */
  exercise_bit_readers (data, size);

  /* --- Anchor part: build an R2004 container so dwg_decode takes the
     decode_R2004 -> read_2004_section_header -> dwg_decode_header_variables
     branch (H2). Splice the fuzz bytes into the section/compressed region so
     the fuzzer owns the controlling fields; keep the reference harness's
     byte-to-API mapping (pass the whole buffer to dwg_decode). --- */
  {
    unsigned char *container = (unsigned char *)malloc (size);
    if (!container)
      return 0;
    memcpy (container, data, size);

    /* Force R_2004 magic 'AC1018' at offset 0 so dwg_version_hdr_type()
       selects R_2004 and dwg_decode dispatches to decode_R2004. */
    const char *magic = "AC1018";
    memcpy (container, magic, 6);

    Dwg_Data dwg;
    Bit_Chain dat;
    memset (&dwg, 0, sizeof (dwg));
    memset (&dat, 0, sizeof (dat));
    dat.chain = container;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* exercise a couple more public entry points on the decoded data */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
      }
    dwg_free (&dwg);

    free (container);
  }

  /* --- NEW ROUTE part B: also feed the ORIGINAL (unmodified) magic through
     dwg_decode, matching the reference harness's exact byte-to-API mapping so
     the recorded PoC still drives the anchored R13-R2000 path when its own
     magic is present. --- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      unsigned char *copy = (unsigned char *)malloc (size);
      if (copy)
        {
          memcpy (copy, data, size);
          Dwg_Data dwg2;
          Bit_Chain dat2;
          memset (&dwg2, 0, sizeof (dwg2));
          memset (&dat2, 0, sizeof (dat2));
          dat2.chain = copy;
          dat2.size = size;
          dat2.byte = 0;
          dat2.bit = 0;
          (void)dwg_decode (&dat2, &dwg2);
          dwg_free (&dwg2);
          free (copy);
        }
    }

  return 0;
}