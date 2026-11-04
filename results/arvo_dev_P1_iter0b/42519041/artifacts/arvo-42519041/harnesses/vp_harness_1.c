/*****************************************************************************/
/* Sibling-bug harness for the heap-buffer-overflow in bit_read_B           */
/* (src/bits.c:154) reached via                                             */
/*   dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables          */
/*                                                                          */
/* ROOT CAUSE                                                               */
/*   bit_read_B reads dat->chain[dat->byte] after advancing the bit cursor  */
/*   without the CHK_OVERFLOW guard actually clamping to the real buffer    */
/*   bound in every path: the R13/R2000 header-variable decoder streams out */
/*   a large number of single-bit / multi-byte reads whose total length is  */
/*   driven by attacker-controlled section sizes and type fields, so the    */
/*   bit cursor can walk one past the end of dat->chain and bit_read_B      */
/*   dereferences it.  Any caller that marches the Bit_Chain cursor off the */
/*   end of the buffer and then performs a bit-level read is a sibling.     */
/*                                                                          */
/* ANCHOR                                                                   */
/*   The recorded PoC is a DWG (magic "AC1015" == R_2000).  The reference   */
/*   harness feeds (data,size) straight into dwg_decode when the first two  */
/*   bytes are 'A','C'.  We keep exactly that bytes->API mapping so the     */
/*   seed stays live, then EXPLORE: we re-run the decode against clones of  */
/*   the parsed state and additionally drive the same bit-stream state      */
/*   through the low-level bit readers that sit directly above the crash    */
/*   frame, so mutations can reach bit_read_B along routes the generic      */
/*   target does not exercise.                                              */
/*****************************************************************************/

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

/* Exercise the bit-level readers named directly in the crash call-graph
 * (bit_read_B's "called by" set) against a Bit_Chain whose cursor is being
 * pushed toward / past the buffer end.  These are the exact primitives the
 * header-variable decoder streams, so this re-creates the root-cause
 * condition (reading at the boundary) under fuzzer control.  Each reader
 * carries its own CHK_OVERFLOW; a sibling bug is any that reads out of
 * bounds anyway. */
static void
hammer_bit_readers (const unsigned char *data, size_t size)
{
  if (!size)
    return;

  /* A standalone Bit_Chain over the raw bytes. */
  Bit_Chain dat;
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.version = R_2000;
  dat.from_version = R_2000;

  /* Walk the whole stream one bit-reader at a time, letting the cursor
   * approach and reach the end.  The selector byte varies which reader we
   * use so mutations explore different read widths at the boundary. */
  size_t guard = 0;
  while (dat.byte < dat.size && guard < (size * 16) + 64)
    {
      unsigned char sel = dat.chain[dat.byte % dat.size];
      guard++;
      switch (sel & 0x0f)
        {
        case 0:
          (void)bit_read_B (&dat);
          break;
        case 1:
          (void)bit_read_BB (&dat);
          break;
        case 2:
          (void)bit_read_3B (&dat);
          break;
        case 3:
          (void)bit_read_4BITS (&dat);
          break;
        case 4:
          (void)bit_read_RC (&dat);
          break;
        case 5:
          (void)bit_read_RS (&dat);
          break;
        case 6:
          (void)bit_read_RL (&dat);
          break;
        case 7:
          (void)bit_read_BS (&dat);
          break;
        case 8:
          (void)bit_read_BL (&dat);
          break;
        case 9:
          (void)bit_read_BLL (&dat);
          break;
        case 10:
          (void)bit_read_MC (&dat);
          break;
        case 11:
          (void)bit_read_UMC (&dat);
          break;
        case 12:
          {
            double x = 0, y = 0, z = 0;
            bit_read_BE (&dat, &x, &y, &z);
          }
          break;
        case 13:
          {
            BITCODE_TF tf = bit_read_bits (&dat, (sel >> 4) + 1);
            free (tf);
          }
          break;
        case 14:
          {
            BITCODE_TF tf = bit_read_TF (&dat, (sel >> 4) + 1);
            free (tf);
          }
          break;
        case 15:
        default:
          (void)bit_read_B (&dat);
          break;
        }
    }

  /* Push one read right at the very edge: set the cursor to the last byte
   * (and various sub-bit positions) and read a single bit, re-creating the
   * exact "READ of size 1" at the boundary from the original report. */
  for (unsigned b = 0; b < 8; b++)
    {
      Bit_Chain edge = dat;
      edge.byte = size - 1;
      edge.bit = b;
      (void)bit_read_B (&edge);
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and an "AC" magic; mirror the
   * reference harness's dispatch so the recorded PoC remains a valid seed. */
  if (size < 3)
    return 0;

  if (data[0] == 'A' && data[1] == 'C')
    {
      /* ---- ANCHOR: the exact bytes->API mapping of the reference target. */
      Dwg_Data dwg;
      Bit_Chain dat;

      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      int err = dwg_decode (&dat, &dwg);

      /* EXPLORE: if the decode produced a usable object graph, poke the
       * post-decode resolution path (same call graph region) before free. */
      if (err < DWG_ERR_CRITICAL)
        {
          BITCODE_RL bmpsize = 0;
          (void)dwg_bmp (&dwg, &bmpsize);
        }

      dwg_free (&dwg);

      /* EXPLORE 2: re-run the decode on a fresh state to probe re-entrancy
       * / any global state bleed around the same cursor-boundary logic. */
      {
        Dwg_Data dwg2;
        Bit_Chain dat2;
        memset (&dwg2, 0, sizeof (dwg2));
        memset (&dat2, 0, sizeof (dat2));
        dat2.chain = (unsigned char *)data;
        dat2.size = size;
        (void)dwg_decode (&dat2, &dwg2);
        dwg_free (&dwg2);
      }
    }

  /* EXPLORE 3: independent of the magic check, drive the low-level bit
   * readers that sit immediately above the crash frame directly over the
   * fuzzed bytes.  This reaches bit_read_B along its "called by" routes
   * (bit_read_3B / bit_read_BE / bit_read_BLL / bit_read_bits / ...) which
   * the generic dwg_decode-only target never isolates. */
  hammer_bit_readers (data, size);

  return 0;
}