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

/* H3 route: drive the fuzz bytes through the R2007 container so that
 * decode_R2007 -> read_r2007_init / read_2007_section_header ->
 * dwg_decode_header_variables runs on an attacker-sized R2007 buffer,
 * exercising the same unbounded bit_read_B reads along a NEW path that
 * no accepted harness walks (R2007 instead of the PoC's R2000).
 *
 * We keep the reference harness's exact byte->API mapping for the PoC
 * (pass (data,size) straight to dwg_decode) as the anchor, and add the
 * R2007 exploration BEFORE that anchored call so the fixed build runs
 * both routes.
 */

/* Build an R2007 container from the fuzz bytes. We emit the fixed
 * 'AC1021' magic and a minimal-but-plausible R2007 file header, then
 * splice the remaining fuzz bytes into the page/section map region so
 * the fuzzer owns the data that steers decode_R2007 deeper. We do NOT
 * clamp the size/address-like fields; the fuzzer gets the full range. */
static unsigned char *
build_r2007_container (const uint8_t *data, size_t size, size_t *out_size)
{
  /* R2007 header area: 6 bytes magic + several header fields before the
   * (encrypted) r2007 file header. We make the container at least large
   * enough for dwg_decode's size<58 guard and splice fuzz bytes after
   * the magic so the version check passes but everything else varies. */
  size_t cap = size + 128;
  unsigned char *buf = (unsigned char *)malloc (cap);
  if (!buf)
    return NULL;
  memset (buf, 0, cap);

  /* 'AC1021' => R_2007 */
  memcpy (buf, "AC1021", 6);
  buf[6] = 0x00;
  buf[7] = 0x00;

  /* Splice the fuzz payload right after the 8-byte header prefix so the
   * fuzzer controls the R2007 header/page/section-map bytes that
   * read_r2007_init / read_2007_section_header consume. */
  size_t copy = size;
  if (copy > cap - 8)
    copy = cap - 8;
  memcpy (buf + 8, data, copy);

  *out_size = 8 + copy;
  if (*out_size < 58)
    *out_size = 58; /* pass dwg_decode's minimum-size guard */
  return buf;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* ---- NEW ROUTE: R2007 container -> decode_R2007 -> header vars ---- */
  {
    size_t r2007_size = 0;
    unsigned char *r2007 = build_r2007_container (data, size, &r2007_size);
    if (r2007)
      {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = r2007;
        dat2.size = r2007_size;
        dat2.byte = 0;
        dat2.bit = 0;

        /* Only attempt the decode when the container actually looks like
         * a DWG, matching the reference harness's 'AC' gate. It always
         * does here (we wrote 'AC1021'), but keep the guard for clarity. */
        if (dat2.size > 2 && dat2.chain[0] == 'A' && dat2.chain[1] == 'C')
          {
            /* This drives decode_R2007 and its R2007 section-header
             * machinery (read_r2007_init, read_2007_section_header,
             * read_r2007_meta_data) which no accepted harness reaches. */
            (void)dwg_decode (&dat2, &dwg2);
          }
        dwg_free (&dwg2);
        free (r2007);
      }
  }

  /* ---- ANCHOR: feed the PoC bytes to dwg_decode exactly as the
   * reference harness does (same buffer, no prefix, no re-encode). On the
   * vulnerable build the recorded PoC still reaches its site here; on the
   * fixed build this returns and the R2007 route above remains explored. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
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
          /* Exercise an additional public entry on the decoded data. */
          BITCODE_RL bmpsize = 0;
          (void)dwg_bmp (&dwg, &bmpsize);
        }
      dwg_free (&dwg);
    }

  return 0;
}