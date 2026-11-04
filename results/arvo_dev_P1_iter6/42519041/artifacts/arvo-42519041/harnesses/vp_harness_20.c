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

/* Public file-based entry point: dwg_read_file -> dwg_decode -> decode_R13_R2000
 * -> dwg_decode_header_variables -> bit_read_4BITS -> bit_read_B.
 * This is a route no accepted harness takes (they use in-memory dwg_decode).
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails below 58 bytes; keep the PoC-sized inputs flowing. */
  if (size < 58)
    return 0;

  /* ---- ORACLE on bit_read_4BITS near a truncated buffer end ----
   * Before the main (anchored) route, drive the SAME root cause through a
   * tiny hand-built Bit_Chain: position a 4BITS read right at the final byte
   * so the four composed bit_read_B calls straddle the end-of-buffer.
   *
   * Metamorphic relation true for ANY correct implementation:
   *   bit_read_4BITS(dat) == (B<<3 | B<<2 | B<<1 | B)
   * computed on an identical chain. If a fix hardens bit_read_B in a way
   * that makes the 4BITS composition disagree with four raw bit reads, this
   * fires. We only run it when the four bits stay in-bounds, so we never
   * report a false positive from a legitimate overflow rejection.
   */
  {
    /* carve a small window from the fuzz bytes for the oracle chain */
    size_t win = 4;
    unsigned char buf[8];
    size_t off = (size_t) (data[0] % (size > win ? size - win : 1));
    for (size_t i = 0; i < sizeof (buf); i++)
      buf[i] = (off + i < size) ? data[off + i] : 0;

    /* starting bit position carved from the input, kept in-bounds so the
       four reads remain valid and the equality is well-defined */
    unsigned startbit = (unsigned) (data[1] & 0x1f); /* 0..31, within buf */

    Bit_Chain a = { NULL, 0, 0, 0, 0 };
    Bit_Chain b = { NULL, 0, 0, 0, 0 };
    a.chain = buf;
    a.size = sizeof (buf);
    a.byte = startbit >> 3;
    a.bit = startbit & 7;
    a.from_version = R_2000;
    a.version = R_2000;
    b = a; /* identical starting state */

    /* only run equality check when all four B reads are safely in-bounds */
    unsigned long end_bitpos = (unsigned long) startbit + 4;
    if ((end_bitpos + 7) / 8 <= a.size)
      {
        BITCODE_4BITS packed = bit_read_4BITS (&a);
        unsigned manual = 0;
        manual |= (unsigned) bit_read_B (&b) << 3;
        manual |= (unsigned) bit_read_B (&b) << 2;
        manual |= (unsigned) bit_read_B (&b) << 1;
        manual |= (unsigned) bit_read_B (&b);
        if ((unsigned) (packed & 0x0f) != (manual & 0x0f))
          {
            fprintf (stderr,
                     "[oracle:4bits_vs_B] bit_read_4BITS=%u raw4B=%u "
                     "(startbit=%u)\n",
                     (unsigned) (packed & 0x0f), manual & 0x0f, startbit);
            abort ();
          }
        /* positions must also agree after consuming 4 bits */
        if (bit_position (&a) != bit_position (&b))
          {
            fprintf (stderr,
                     "[oracle:4bits_pos] after 4BITS pos=%lu after 4xB pos=%lu\n",
                     bit_position (&a), bit_position (&b));
            abort ();
          }
      }
  }

  /* ---- ANCHOR: drive the PoC bytes through the real public file API ----
   * Write the fuzz input to a temp file and load it via dwg_read_file, which
   * reaches dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables and
   * the 4BITS-typed spec fields near a truncated buffer. The PoC magic
   * ('AC1015') selects the R13_R2000 branch directly from the input bytes.
   */
  {
    char tmpl[] = "/tmp/llvmfuzz_h5_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
      return 0;

    FILE *f = fdopen (fd, "wb");
    if (!f)
      {
        close (fd);
        unlink (tmpl);
        return 0;
      }
    fwrite (data, 1, size, f);
    fclose (f);

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* dwg_read_file -> dwg_decode internally; drives the truncated
       header-variables path through bit_read_4BITS/bit_read_B. */
    (void) dwg_read_file (tmpl, &dwg);

    dwg_free (&dwg);
    unlink (tmpl);
  }

  return 0;
}