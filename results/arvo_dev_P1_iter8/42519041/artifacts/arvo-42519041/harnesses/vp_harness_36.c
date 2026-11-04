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

/* H4 route: keep the reference harness's PoC byte->API mapping for dwg_decode,
 * but open a genuinely new route into the bit-reader region by driving a
 * secondary in-memory Bit_Chain through project functions no accepted harness
 * calls: bit_read_CRC and bit_read_RL_LE. These are the same guard-gap readers
 * (they walk the cursor near EOF just like bit_read_B/bit_read_RC) but reached
 * through callers the current harness set never exercises. We also exercise the
 * public dwg_resolve_handle entry point on the decoded dwg. */

/* Exercise the uncovered bit readers against a short buffer so their
 * CHK_OVERFLOW / cursor-advance logic is hit near the boundary. We make NO
 * assertions about cursor state (that produced a false-positive abort before);
 * ASan alone judges whether an over-read occurred. */
static void probe_uncovered_readers (const uint8_t *buf, size_t n)
{
  if (!buf || !n)
    return;

  /* Drive bit_read_RL_LE: reads 4 bytes LE, walks cursor via bit helpers. */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = (unsigned char *)buf;
    d.size = n;
    d.byte = 0;
    d.bit = 0;
    d.version = R_2000;
    d.from_version = R_2000;
    /* Position the cursor close to the end so the reader's guard is tested on
     * the boundary, where the root-cause off-by-one lives. */
    if (n >= 4)
      d.byte = n - 4;
    (void)bit_read_RL_LE (&d);
  }

  /* Drive bit_read_CRC: a 2-byte RS read, same guard family. Put the cursor
   * exactly at size-1 so a straddling read would over-read by one. */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = (unsigned char *)buf;
    d.size = n;
    d.byte = (n >= 1) ? (n - 1) : 0;
    d.bit = (n & 7);
    d.version = R_2000;
    d.from_version = R_2000;
    (void)bit_read_CRC (&d);
  }

  /* Drive bit_read_RS_LE combined with bit_read_RL_LE at a bit-shifted cursor
   * to let 2-bit straddles cross the last byte (the BB/B over-read family). */
  {
    Bit_Chain d;
    memset (&d, 0, sizeof (d));
    d.chain = (unsigned char *)buf;
    d.size = n;
    d.byte = (n >= 2) ? (n - 2) : 0;
    d.bit = 7;
    d.version = R_2000;
    d.from_version = R_2000;
    (void)bit_read_RS_LE (&d);
  }
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;

  if (size < 2)
    return 0;

  /* NEW ROUTE FIRST: before the anchored dwg_decode, drive the tail of the
   * fuzz bytes through uncovered bit readers so that on the FIXED build (where
   * the original crash is gone) the fuzzer explores this region. On the
   * vulnerable build the PoC still reaches the original site via dwg_decode. */
  probe_uncovered_readers (data, size);

  /* ANCHOR: keep the reference harness's exact byte->API mapping. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      memset (&dwg, 0, sizeof (dwg));

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }

      /* NEW public entry point: dwg_resolve_handle, not called by any accepted
       * harness. Derive several candidate handles from the fuzz bytes and ask
       * the decoded dwg to resolve them; this walks object_ref / object_map
       * structures the decoder populated. */
      {
        unsigned long absref = 0;
        size_t i;
        for (i = 0; i + 3 < size && i < 32; i += 4)
          {
            absref = ((unsigned long)data[i] << 24)
                     | ((unsigned long)data[i + 1] << 16)
                     | ((unsigned long)data[i + 2] << 8)
                     | (unsigned long)data[i + 3];
            (void)dwg_resolve_handle (&dwg, absref);
          }
        /* Also probe a few small handle values that commonly exist. */
        for (absref = 0; absref < 8; absref++)
          (void)dwg_resolve_handle (&dwg, absref);
      }

      dwg_free (&dwg);
    }

  return 0;
}