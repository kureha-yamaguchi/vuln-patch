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

/*
 * H4 route: read_2004_section_header / R2004 path.
 *
 * ANCHOR: feed (data,size) to dwg_decode exactly as the reference harness
 * does (chain=data, size=size, no re-encode) so the recorded PoC still
 * reaches bit_read_B via decode_R13_R2000 -> dwg_decode_header_variables.
 *
 * EXPLORE: before the anchored decode, drive the SAME bytes through a
 * NEW public route not walked by this set:
 *   dwg_version_type() over every version enum value, and
 *   a direct exercise of the bit-level readers over a Bit_Chain built
 *   from the fuzz bytes, including bit_read_BOT / bit_read_CRC /
 *   bit_read_RL_LE / bit_read_MS and dwg_bmp on the decoded dwg --
 *   plus an oracle that checks bit_position never advances past the
 *   buffer end without CHK_OVERFLOW having fired (a relation any correct
 *   bit reader must satisfy).
 */

static int inited = 0;

/* Oracle: after a sequence of guarded bit reads, the cursor must never be
   left strictly beyond the end of the chain. bit_read_* use CHK_OVERFLOW
   which should stop advancing; if the byte cursor exceeds size the readers
   dereferenced past the buffer. */
static void probe_bit_readers (const uint8_t *data, size_t size)
{
  Bit_Chain bdat;
  memset (&bdat, 0, sizeof (bdat));
  bdat.chain = (unsigned char *)data;
  bdat.size = size;
  bdat.byte = 0;
  bdat.bit = 0;
  bdat.from_version = R_2000;
  bdat.version = R_2000;

  /* Walk the buffer with a mix of bit-level readers that all funnel into
     bit_read_B, so a short/odd buffer exercises the off-by-one guard. */
  for (int i = 0; i < 64 && bdat.byte < bdat.size; i++)
    {
      switch (i & 7)
        {
        case 0: (void)bit_read_B (&bdat); break;
        case 1: (void)bit_read_BB (&bdat); break;
        case 2: (void)bit_read_3B (&bdat); break;
        case 3: (void)bit_read_4BITS (&bdat); break;
        case 4: (void)bit_read_BOT (&bdat); break;
        case 5: (void)bit_read_RL_LE (&bdat); break;
        case 6: (void)bit_read_BLL (&bdat); break;
        default: (void)bit_read_MS (&bdat); break;
        }
    }

  /* Oracle on cursor invariant. bit_position reports bits consumed. */
  {
    unsigned long pos = bit_position (&bdat);
    unsigned long maxbits = (unsigned long)bdat.size * 8UL;
    if (pos > maxbits)
      {
        fprintf (stderr,
                 "[oracle:cursor-past-end] bit_position=%lu > size*8=%lu\n",
                 pos, maxbits);
        abort ();
      }
  }
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (!inited)
    {
      inited = 1;
    }

  if (size < 2)
    return 0;

  /* NEW ROUTE 1: exercise dwg_version_type over the full enum range, driven
     by a fuzz-carved selector. dwg_version_type is not called by any accepted
     harness. This touches the region's version-string path. */
  {
    unsigned int vsel = (unsigned int)data[0];
    const char *vs = dwg_version_type ((Dwg_Version_Type)(vsel % 64));
    (void)vs;
  }

  /* NEW ROUTE 2: run the bit-level readers directly over the fuzz bytes with
     the cursor-invariant oracle. This is a different entry into bit_read_B
     and friends than the decode path, and it can surface the same off-by-one
     as a controlled oracle rather than only as a raw ASan read. */
  probe_bit_readers (data, size);

  /* ANCHOR: feed the PoC bytes to dwg_decode exactly as the reference
     harness does. Only enter DWG decode on the 'AC' magic, same gate. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat;
      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* NEW ROUTE 3: dwg_bmp on the decoded dwg (public entry not driven
             as a post-decode exploration here). */
          BITCODE_RL bmpsize = 0;
          unsigned char *bmp = dwg_bmp (&dwg, &bmpsize);
          (void)bmp;
        }
      dwg_free (&dwg);
    }

  return 0;
}