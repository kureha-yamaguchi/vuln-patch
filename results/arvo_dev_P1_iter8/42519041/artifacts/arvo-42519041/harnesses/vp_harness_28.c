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

/* H1 sibling probe: bit_read_BB (and its relatives bit_read_BLL / bit_read_BT /
 * bit_read_4BITS) share bit_read_B's CHK_OVERFLOW gap: for 2-bit codes that
 * straddle the last byte, when dat->bit == 7 they dereference chain[byte+1]
 * even though byte < size. The main route still drives the recorded PoC into
 * dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables so the seed
 * remains valid; the second stage opens a NEW route by calling bit_read_BB /
 * bit_read_BLL / bit_read_BT / bit_read_4BITS directly over a tiny crafted
 * chain and asserts a bound relation no sanitizer checks. */

/* Oracle: no bit reader should advance dat->byte past dat->size, and no read
 * should have dereferenced beyond the chain. We verify the cursor invariant
 * that any correct reader must preserve: after reading, bit_position() must be
 * <= size*8 (the end of the buffer). A straddling BB that touched byte+1 when
 * byte+1 >= size violates this. */
static void oracle_check_cursor(Bit_Chain *dat, const char *what)
{
    unsigned long pos = bit_position (dat);
    unsigned long maxpos = (unsigned long)dat->size * 8UL;
    if (pos > maxpos)
      {
        fprintf (stderr,
                 "[oracle:bb_cursor_past_end] %s advanced cursor to bit %lu > %lu (size=%lu)\n",
                 what, pos, maxpos, (unsigned long)dat->size);
        abort ();
      }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Stage 1: anchor. Build / pass the DWG the same way the reference
     * harness does so the recorded PoC stays a valid seed and still reaches
     * dwg_decode_header_variables -> bit_read_BB. ---- */
    if (size < 58)
      return 0;

    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* fall through to stage 2 regardless */
          }
        dwg_free (&dwg);
      }

    /* ---- Stage 2: NEW ROUTE. Drive the fuzzed bytes directly through the
     * 2-bit / multi-bit readers that share bit_read_B's overflow gap but that
     * no accepted harness calls: bit_read_BB, bit_read_BLL, bit_read_BT,
     * bit_read_4BITS. Position the cursor near EOF with bit==7 so a straddling
     * code forces the byte+1 over-read, and check the cursor oracle after. ---- */

    /* Use a small, fuzzer-owned payload so the readers operate on a tightly
     * sized chain where a one-byte over-read is detectable. */
    size_t paylen = (size % 16) + 1;        /* 1..16 bytes */
    if (paylen > size)
        paylen = size;
    unsigned char *buf = (unsigned char *)malloc (paylen);
    if (!buf)
        return 0;
    memcpy (buf, data + (size - paylen), paylen);

    /* Carve the starting bit position from the fuzz bytes; give libFuzzer the
     * whole range including the off-by-one boundary (byte == size). */
    unsigned long start_byte = (unsigned long)data[2] % (paylen + 1);
    unsigned int  start_bit  = data[3] & 0x7;

    {
        Bit_Chain bb = { NULL, 0, 0, 0, 0 };
        bb.chain = buf;
        bb.size = paylen;
        bb.byte = start_byte;
        bb.bit = start_bit;
        bb.version = R_2000;
        bb.from_version = R_2000;

        /* Exercise bit_read_BB repeatedly across the tail. Each 2-bit read can
         * straddle the final byte when bit==7. */
        for (int i = 0; i < 24; i++)
          {
            if (bb.byte > bb.size)
                break;
            (void)bit_read_BB (&bb);
            oracle_check_cursor (&bb, "bit_read_BB");
          }
    }

    /* bit_read_4BITS: four consecutive single bits via bit_read_B. */
    {
        Bit_Chain fb = { NULL, 0, 0, 0, 0 };
        fb.chain = buf;
        fb.size = paylen;
        fb.byte = (unsigned long)data[4] % (paylen + 1);
        fb.bit = data[5] & 0x7;
        fb.version = R_2000;
        fb.from_version = R_2000;
        for (int i = 0; i < 8; i++)
          {
            if (fb.byte > fb.size)
                break;
            (void)bit_read_4BITS (&fb);
            oracle_check_cursor (&fb, "bit_read_4BITS");
          }
    }

    /* bit_read_BT: a BT reads one BB then possibly a BD; starts with a BB code
     * that straddles the last byte in the same way. */
    {
        Bit_Chain bt = { NULL, 0, 0, 0, 0 };
        bt.chain = buf;
        bt.size = paylen;
        bt.byte = (unsigned long)data[6] % (paylen + 1);
        bt.bit = data[7] & 0x7;
        bt.version = R_2000;
        bt.from_version = R_2000;
        for (int i = 0; i < 4; i++)
          {
            if (bt.byte > bt.size)
                break;
            (void)bit_read_BT (&bt);
            oracle_check_cursor (&bt, "bit_read_BT");
          }
    }

    /* bit_read_BLL: reads a 3-bit length-prefix (via bit_read_B x3) then that
     * many bytes; the loop trusts the carved length and keeps reading past EOF.
     * Hypothesis H2's helper, and another unexercised caller of bit_read_B. */
    {
        Bit_Chain bl = { NULL, 0, 0, 0, 0 };
        bl.chain = buf;
        bl.size = paylen;
        bl.byte = (unsigned long)data[1] % (paylen + 1);
        bl.bit = data[0] & 0x7;
        bl.version = R_2000;
        bl.from_version = R_2000;
        for (int i = 0; i < 4; i++)
          {
            if (bl.byte > bl.size)
                break;
            (void)bit_read_BLL (&bl);
            oracle_check_cursor (&bl, "bit_read_BLL");
          }
    }

    free (buf);
    return 0;
}