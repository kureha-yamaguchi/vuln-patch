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

/* Drive the SAME fuzz bytes through a different dialect (R2004/R2007)
 * so execution reaches decode_R2004 / decode_R2007 / read_r2007_init /
 * read_data_section -- the sibling size-trusting copy path (H6). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: feed the PoC bytes to dwg_decode exactly as the
   * reference harness does, so the recorded AC1006 PoC still reproduces. */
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
          /* exercise a resolve path too (already covered elsewhere, harmless) */
          dwg_resolve_objectrefs_silent (&dwg);
        }
      dwg_free (&dwg);
    }

  /* ---- Exploration: build an R2004 / R2007 container from the fuzz bytes
   * so the r2004/r2007 decoders run with fuzzer-controlled section-map and
   * data_size fields, steering into read_data_section (H6). */
  if (size < 16)
    return 0;

  /* We need a reasonably large buffer; the r2004 decoders read far into the
   * file header + section locator.  Allocate a generous container and splice
   * the fuzz bytes into the parts the r2004 header parser reads. */
  size_t cap = size + 0x400;
  unsigned char *buf = (unsigned char *)calloc (cap, 1);
  if (!buf)
    return 0;

  /* Choose the dialect from a fuzz byte: AC1018 (R2004) or AC1021 (R2007)
   * or AC1024 (R2010, decoded via decode_R2004 after read_r2007_init). */
  static const char *versions[] = { "AC1018", "AC1021", "AC1024" };
  const char *ver = versions[data[0] % 3];
  memcpy (buf, ver, 6);
  /* bytes 6..11: spaces / maintenance / version markers in real files */
  memset (&buf[6], 0x20, 6);

  /* Splice the whole fuzz payload after the magic so the r2004 file header,
   * section locator records and compressed section info are all under fuzzer
   * control -- section->data_size and page sizes that bound the decomp copy
   * live in this region. */
  {
    size_t off = 12;
    size_t n = size;
    if (off + n > cap)
      n = cap - off;
    memcpy (&buf[off], data, n);
  }

  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = buf;
    dat2.size = cap;
    dat2.byte = 0;
    dat2.bit = 0;

    /* New route: initialise the r2007 reader state before decode, the way
     * dwg_decode does for >= R_2010.  This touches read_r2007_init, a
     * region function no accepted harness calls. */
    read_r2007_init (&dwg2);

    /* dwg_decode dispatches on the magic we wrote: AC1018 -> decode_R2004,
     * AC1021 -> decode_R2007, AC1024 -> decode_R2004 (after r2007 init).
     * Both paths flow into read_data_section with fuzzer-owned data_size. */
    dwg_decode (&dat2, &dwg2);
    dwg_free (&dwg2);
  }

  free (buf);
  return 0;
}