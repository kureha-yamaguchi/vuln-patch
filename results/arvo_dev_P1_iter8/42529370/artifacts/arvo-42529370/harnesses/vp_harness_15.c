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

/* Anchor route: exactly the reference harness byte-to-API mapping, so the
   recorded PoC still reaches decode_preR13_entities via dwg_decode.
   New route: build an R2004/R2007 (AC1018/AC1021) container in-memory from the
   fuzz bytes so dwg_decode dispatches to decode_R2004 / decode_R2007 ->
   read_data_section (H8), with section/page sizes carved from the input, and
   additionally exercise dwg_block_control (a public entry point not called by
   any accepted harness). */

static void
run_anchor (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same condition and same call shape as the reference harness. */
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return;
        }
      /* Exercise an uncovered public accessor on the decoded model. */
      (void)dwg_block_control (&dwg);
    }
  dwg_free (&dwg);
}

/* Build a minimal R2004/R2007 container header so dwg_decode routes into the
   compressed-section machinery (decode_R2004 / decode_R2007 / read_data_section).
   We own the magic (AC1018 or AC1021) and splice fuzz bytes into the file-header
   fields that drive section/page sizing. */
static void
run_r2004_route (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  size_t buflen;
  unsigned char *buf;
  int sel;

  if (size < 16)
    return;

  /* Give the library a generously sized buffer; the R2004 header fields and
     section/page sizes below are read from offsets within it and are the
     "trusted length" inputs for read_data_section. */
  buflen = size + 0x400;
  buf = (unsigned char *)calloc (1, buflen);
  if (!buf)
    return;

  /* Choose the dialect from a carved byte: AC1018 (R2004) or AC1021 (R2007). */
  sel = data[0] & 1;
  if (sel)
    memcpy (buf, "AC1021", 6); /* R2007 -> decode_R2007 */
  else
    memcpy (buf, "AC1018", 6); /* R2004 -> decode_R2004 */

  /* Standard DWG header tail after the 6-byte magic:
     byte 6: a flag byte, bytes 7-10: codepage/dwgversion area, byte 11: maint,
     then a preview address (RL) at 0x0d. Fill with fuzz-derived bytes so the
     r2004 file-header decode proceeds instead of bailing on the magic. */
  buf[6] = 0x00;
  /* release/maint/codepage bytes */
  buf[7] = data[1];
  buf[8] = data[2];
  buf[9] = data[3];
  buf[10] = data[4];
  buf[11] = data[5];
  buf[12] = 0x00;

  /* Splice the remaining fuzz bytes into the body: these carry the encrypted
     R2004 file header (which yields section_map addresses, data_size, page
     sizes) that read_data_section trusts. Let the fuzzer own them entirely —
     no clamping. */
  {
    size_t n = size - 6;
    if (n > buflen - 0x10)
      n = buflen - 0x10;
    memcpy (buf + 0x10, data + 6, n);
  }

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      (void)dwg_block_control (&dwg);
    }
  dwg_free (&dwg);
  free (buf);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 3)
    return 0;

  /* NEW ROUTE FIRST: drive the fuzz bytes through the R2004/R2007 container so
     mutations explore decode_R2004/decode_R2007 -> read_data_section (H8)
     before the anchor can re-find the original preR13 crash. This runs fully on
     the fixed build. */
  run_r2004_route (data, size);

  /* ANCHOR: keep the reference harness byte-to-API mapping intact so the
     recorded preR13 PoC still reaches its site. */
  run_anchor (data, size);

  return 0;
}