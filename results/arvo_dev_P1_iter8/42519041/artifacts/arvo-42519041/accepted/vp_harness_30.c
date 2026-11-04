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

/* H2: bit_read_BLL off-by-one / past-end read via a length-prefixed loop
 * that calls bit_read_B 0..8 times, trusting the embedded nibble count.
 *
 * Route 1 (anchor): build an R2000 (AC1015) container so dwg_decode takes
 *   decode_R13_R2000 -> dwg_decode_header_variables, whose spec contains
 *   BLL-typed variables. Truncation drives those readers past EOF.
 *
 * Route 2 (NEW, not in accepted set): directly invoke bit_read_BLL on an
 *   undersized Bit_Chain carved from the fuzz bytes. This exercises the
 *   same root cause (CHK_OVERFLOW gap + loop that keeps calling bit_read_B
 *   past byte==size) through a different public entry point than any
 *   accepted harness, and lets the fuzzer own the length nibble + body.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Route 2 first: direct bit_read_BLL on carved undersized chain ----
     * Doing the NEW route before the anchored crash-site call means that on
     * the FIXED build (where the decode crash is gone) this still runs and
     * the fuzzer can explore the BLL length-loop path from here.
     */
    if (size >= 1)
      {
        /* Carve a small chain: the fuzzer owns every byte, including the
         * leading length nibble that bit_read_BLL reads to size its
         * bit_read_B loop. Deliberately give it a tiny buffer so a large
         * carved length drives reads to/over the end. */
        unsigned char *small;
        size_t slen = size < 16 ? size : 16;
        small = (unsigned char *)malloc (slen ? slen : 1);
        if (small)
          {
            Bit_Chain bll_dat;
            memset (&bll_dat, 0, sizeof (bll_dat));
            if (slen)
              memcpy (small, data, slen);
            bll_dat.chain = small;
            bll_dat.size = slen;
            bll_dat.byte = 0;
            /* Fuzzer owns the start bit position (0..7); straddling the
             * last byte is exactly the sibling condition for bit_read_B. */
            bll_dat.bit = (unsigned char)(data[0] & 7);
            bll_dat.from_version = R_2000;
            bll_dat.version = R_2000;
            bll_dat.opts = 0;

            /* Direct call into the not-yet-exercised reader. */
            (void)bit_read_BLL (&bll_dat);

            free (small);
          }
      }

    /* ---- Route 1: anchored R13-R2000 decode reaching the BLL header vars.
     * Build the container ourselves so the library starts inside the right
     * dialect (AC1015 == R_2000), and splice the fuzz bytes into the body
     * that holds the section locator + header-variables region.
     */
    if (size < 64)
      return 0;

    {
        size_t total = size;
        unsigned char *buf = (unsigned char *)malloc (total);
        if (!buf)
          return 0;

        /* Start from the fuzz bytes verbatim (keeps the PoC seed valid:
         * the recorded PoC already begins with the AC1015 magic). */
        memcpy (buf, data, total);

        /* Force the version magic to AC1015 (R_2000) so dwg_decode dispatches
         * to decode_R13_R2000, the branch where header_variables.spec with
         * its BLL fields is walked. We overwrite only the 6 magic bytes and
         * leave the rest (section locator addr/size, header vars, truncation)
         * entirely under fuzzer control. */
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '1';
        buf[5] = '5';

        {
            Dwg_Data dwg;
            Bit_Chain dat;
            memset (&dwg, 0, sizeof (dwg));
            memset (&dat, 0, sizeof (dat));
            dat.chain = buf;
            dat.size = total;
            dat.byte = 0;
            dat.bit = 0;

            /* dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables
             *   -> (BLL-typed var) -> bit_read_BLL -> bit_read_B
             * The library owns nothing of buf after return; we free it below. */
            (void)dwg_decode (&dat, &dwg);

            dwg_free (&dwg);
        }

        free (buf);
    }

    return 0;
}