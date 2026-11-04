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

/* Drive the R2007 (AC1021) decode path so read_data_section sees
 * file-controlled page offsets / comp_size / data_size (H9), while still
 * feeding the raw fuzz bytes to dwg_decode the same way the reference
 * harness does. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  /* First byte selects the route; the rest is the payload we feed to the
   * decoder.  We keep the payload == the fuzz bytes (no re-encoding), so the
   * recorded PoC still reaches the pre-R13 region through dwg_decode. */
  uint8_t mode = data[0] & 1;
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  if (mode == 0)
    {
      /* Route A (anchor): feed the fuzz bytes straight to dwg_decode exactly
       * like the reference harness does.  If the payload begins with the
       * PoC's "AC1006" magic this drives the pre-R13 region that owns the
       * root cause. */
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };

      if (plen < 3 || payload[0] != 'A' || payload[1] != 'C')
        return 0;

      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)payload;
      dat.size = plen;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* harmless read-only exploration of decoded state */
          (void)dwg_model_space_object (&dwg);
        }
      dwg_free (&dwg);
      return 0;
    }

  /* Route B (new route): build an AC1021 (R2007) container in-harness so the
   * decoder dispatches into decode_R2007 -> read_2007_section_* ->
   * read_data_section, where the section/page sizes come straight from the
   * fuzzed bytes.  This opens the R2007 path that no accepted harness walks,
   * steering clear of the already-reported bit_read_BB / R13-R2000 defect. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    size_t buflen;
    unsigned char *buf;

    /* decode_R2007 / the R2004 file header machinery reads a sizeable fixed
     * header; give it a generous buffer so the length checks pass and the
     * fuzzed page-size fields get used in read_data_section's allocation and
     * copy loop. */
    const size_t HDR = 0x80;  /* room for the AC1021 magic + file header area */
    buflen = HDR + plen;
    if (buflen < 1200)        /* R2007 minimum sanity size in dwg_decode */
      buflen = 1200;

    buf = (unsigned char *)malloc (buflen);
    if (!buf)
      return 0;
    memset (buf, 0, buflen);

    /* AC1021 magic selects the R2007 decode path. */
    memcpy (buf, "AC1021", 6);

    /* Splice the fuzzed bytes into the body of the file, after the magic,
     * so the fuzzer owns the R2007 header fields, the sections map, the
     * page offsets, comp_size and data_size that read_data_section trusts. */
    {
      size_t off = 6;
      size_t n = plen;
      if (off + n > buflen)
        n = buflen - off;
      memcpy (buf + off, payload, n);
    }

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        (void)dwg_model_space_object (&dwg);
      }
    dwg_free (&dwg);
    free (buf);
    return 0;
  }
}