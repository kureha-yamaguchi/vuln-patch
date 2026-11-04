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

/* Drive dwg_decode for a given in-memory buffer, pre-R13 / R2007 only.
   We keep teardown minimal and never touch encode/dxf/json stages. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* ----------------------------------------------------------------
     ANCHOR: if this looks like a real DWG magic ("AC" prefix), feed
     the bytes to dwg_decode exactly as the reference harness does.
     The recorded PoC begins "AC1006..." and must reach decode_preR13
     through this unchanged mapping.
     ---------------------------------------------------------------- */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
      return 0;
    }

  /* ----------------------------------------------------------------
     EXPLORE (H9): build an AC1021 (R2007) container from the fuzz
     payload and drive dwg_decode down the R2007 branch
     (decode_R2007 -> read_2007_section_* -> read_data_section).
     This is a different version path from the pre-R13 crash and from
     the R13-R2000 bit_read_BB sinkhole; it exercises read_r2007_init
     and the R2007 section-map / page-size trust that is the parallel
     site of the root-cause assumption.

     The whole remaining input after the magic is fuzzer-owned, so the
     fuzzer can freely vary section/page offsets, comp_size and
     data_size fields that read_data_section trusts.
     ---------------------------------------------------------------- */

  /* Need enough room for a plausible R2007 header region. The decoder
     reads a fixed-size encrypted header + section/page maps; keep the
     synthesized buffer at least a few hundred bytes so it does not
     bail on the minimum-size checks before reaching the section code. */
  size_t payload = size;
  size_t buflen = payload + 0x100;
  if (buflen < 0x400)
    buflen = 0x400;

  unsigned char *buf = (unsigned char *)malloc (buflen);
  if (!buf)
    return 0;
  memset (buf, 0, buflen);

  /* R2007 magic. dwg_version_hdr_type maps "AC1021" -> R_2007, which
     makes dwg_decode take the VERSION (R_2007) branch -> decode_R2007. */
  memcpy (buf, "AC1021", 6);

  /* Splice the fuzz payload after the 6-byte magic so that mutations
     drive the header bytes, the section locator, section map and page
     map -- the fields read_data_section/read_system_page trust for
     comp_size / data_size / page offsets. */
  {
    size_t copy = payload;
    if (copy > buflen - 6)
      copy = buflen - 6;
    memcpy (buf + 6, data, copy);
  }

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    /* Uncovered region entry point: initialises the r2007 decode state
       (loglevel etc.) before the version dispatch would. This is the
       path dwg_decode itself takes for SINCE(R_2010); calling it here
       opens the read_r2007_init route explicitly for the R2007 drive. */
    read_r2007_init (&dwg);

    /* Now dispatch: version is AC1021 -> decode_R2007 -> read_data_section. */
    (void)dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}