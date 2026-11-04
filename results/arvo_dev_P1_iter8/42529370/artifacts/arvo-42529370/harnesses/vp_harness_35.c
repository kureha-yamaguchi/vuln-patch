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

/* Route-opening check: reach bit_check_CRC / bit_calc_CRC and
   dwg_block_control, none exercised by earlier harnesses, then drive
   the same bytes through dwg_decode exactly as the reference harness. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 58)
    return 0;
  /* mirror the reference harness gate: DWG magic starts with 'A','C' */
  if (!(size > 2 && data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* ---- NEW ROUTE: exercise CRC helpers directly on the fuzzed buffer ----
     These are region functions not touched by any accepted harness.
     They read a window of the input the same way the preR13 header CRC
     validation does (bit_calc_CRC over [0..len), then compare). This opens
     the bit_calc_CRC / bit_check_CRC route and lets the fuzzer discover
     over-reads in those length-trusting helpers independently. */
  {
    Bit_Chain cdat = { NULL, 0, 0, 0, 0 };
    cdat.chain = (unsigned char *)data;
    cdat.size = size;
    cdat.byte = 0;
    cdat.bit = 0;
    /* carve a start offset and length window from the trailing bytes so
       the fuzzer controls the span fed to the CRC routines */
    {
      size_t start = (size_t)data[size - 1];
      size_t span = ((size_t)data[size - 2] << 8) | (size_t)data[size - 3];
      if (start < size)
        {
          /* bit_calc_CRC trusts (addr,len): give it a bounded-but-fuzzed len */
          size_t len = span % (size + 1);
          if (len <= size)
            {
              volatile uint16_t crc
                  = bit_calc_CRC (0xC0C1, (unsigned char *)data, len);
              (void)crc;
            }
          /* bit_check_CRC reads 2 bytes at the current position after the
             window and compares; trust-length sibling of the header CRC */
          cdat.byte = start;
          cdat.bit = 0;
          (void)bit_check_CRC (&cdat, 0, 0xC0C1);
        }
    }
  }

  /* ---- ANCHOR: feed (data,size) to dwg_decode exactly like the reference
     harness, so the recorded AC1006 PoC still reaches decode_preR13 ->
     decode_preR13_entities -> memcpy unchanged. The AC1021 branch of the
     same decode reaches decode_R2007 -> obj_string_stream (H9) once the
     fuzzer mutates the magic/version bytes. ---- */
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

  /* ---- Diverge: drive the decoded state through functions no accepted
     harness calls. dwg_block_control walks the decoded control object,
     another consumer of the preR13/R2007-populated object vector. ---- */
  {
    Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
    if (bc)
      {
        volatile BITCODE_BL n = bc->num_entries;
        (void)n;
      }
  }

  dwg_free (&dwg);
  return 0;
}