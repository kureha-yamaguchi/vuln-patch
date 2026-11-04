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

/* decode_r11_auxheader is a sibling callee of decode_preR13 in the region,
   not called by any accepted harness. Declared here to open a new route. */
extern int decode_r11_auxheader (Bit_Chain *restrict dat,
                                 Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need a buffer >= 0x1f0 to pass decode_preR13's size gate, plus some
     slack for the entities region overread to actually fire. */
  const size_t MINBUF = 0x200;
  size_t buflen;
  unsigned char *buf;
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 32)
    return 0;

  /* Make a working buffer: at least MINBUF, but allow the fuzzed payload
     to be larger so section offsets can legitimately exceed dat->size. */
  buflen = size < MINBUF ? MINBUF : size;
  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;

  /* Start from the fuzz bytes (padded with spaces), so libFuzzer mutations
     of the recorded PoC flow through, then splice the fixed scaffold that
     forces the PRE(R_13b1) AC1006 branch. */
  memset (buf, 0x20, buflen);
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Fixed magic/version: AC1006 selects the preR13 (R_11) path in
     dwg_decode -> decode_preR13. Keep the PoC's own first bytes otherwise. */
  memcpy (buf, "AC1006", 6);

  /*
   * Header-variable region: decode_preR13 reads the Dwg_Header via
   * header.spec starting at dat->byte = 0x06, deriving blocks_start/size,
   * extras_start/size. decode_preR13_header_variables (at ~0x5e) then reads
   * header_vars incl. dwg_size/numentities, which PRE(R_2_0b) become the
   * trusted entities_end / (entities_end - entities_start) size argument to
   * decode_preR13_entities -> the unbounded memcpy.
   *
   * Carve those controlling fields explicitly from the fuzz bytes and give
   * libFuzzer the WHOLE range (no clamping): large dwg_size vs. a small
   * dat->size is exactly the assumption H4 violates.
   */
  {
    /* 32-bit LE dwg_size candidate carved from fuzz bytes [8..11]. */
    uint32_t dwg_size = (uint32_t)data[8]
                        | ((uint32_t)data[9] << 8)
                        | ((uint32_t)data[10] << 16)
                        | ((uint32_t)data[11] << 24);
    /* 32-bit LE numentities candidate carved from fuzz bytes [12..15]. */
    uint32_t numents = (uint32_t)data[12]
                       | ((uint32_t)data[13] << 8)
                       | ((uint32_t)data[14] << 16)
                       | ((uint32_t)data[15] << 24);

    /* Splice these near the start of the header-variable region so they
       become the trusted dwg_size/numentities. We do not know the exact
       header.spec byte offsets at compile time, so write the raw fuzz-
       derived 32-bit words into a couple of candidate slots inside the
       header-variable window (0x5e..0x1f0), letting the parser pick them
       up as unvalidated lengths. The fuzzer owns these bytes. */
    size_t hv = 0x60;
    if (hv + 8 <= buflen)
      {
        buf[hv + 0] = (unsigned char)(dwg_size);
        buf[hv + 1] = (unsigned char)(dwg_size >> 8);
        buf[hv + 2] = (unsigned char)(dwg_size >> 16);
        buf[hv + 3] = (unsigned char)(dwg_size >> 24);
        buf[hv + 4] = (unsigned char)(numents);
        buf[hv + 5] = (unsigned char)(numents >> 8);
        buf[hv + 6] = (unsigned char)(numents >> 16);
        buf[hv + 7] = (unsigned char)(numents >> 24);
      }
  }

  /* --- First the ANCHORED public decode (reference mapping preserved) --- */
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /*
   * NEW ROUTE: re-drive the same parsed state through decode_r11_auxheader,
   * a sibling callee of decode_preR13 not exercised by any accepted harness.
   * It reads auxheader fields/lengths from the same file buffer with the same
   * "file-supplied length fits dat->size" assumption. We reset the cursor to
   * the top of the buffer so it parses the fuzz-controlled header region.
   */
  {
    Bit_Chain aux = dat;
    aux.byte = 0;
    aux.bit = 0;
    (void)decode_r11_auxheader (&aux, &dwg);
  }

  dwg_free (&dwg);
  free (buf);
  return 0;
}