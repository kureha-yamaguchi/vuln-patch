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

/* project-internal entry points we drive for a NEW route into the region */
extern void read_r2007_init (Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf = NULL;

  /* Need enough to carry an AC magic + R2007 header scaffolding. */
  if (size < 64)
    return 0;

  /* Work on a private copy so we can force the version magic and splice
     fuzzer-controlled R2007 section/page fields without touching the
     libFuzzer-owned buffer. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* --- Steer AWAY from the R13..R2000 path (the unrelated bit_read_BB
     over-read in dwg_decode_header_variables). We do this by forcing the
     version magic to AC1021 (R2007) whenever the input looks like a DWG,
     so dwg_decode dispatches into decode_R2007 -> read_2007_section_* ->
     read_data_section, the H9 sibling site, instead of decode_R13_R2000. */
  if (!(size > 2 && buf[0] == 'A' && buf[1] == 'C'))
    {
      /* Not a DWG-shaped input for the reference harness; ignore so we
         never drive the DXF/JSON generic paths this set doesn't care
         about. */
      free (buf);
      return 0;
    }

  /* Overwrite the 6-byte version code with the R2007 magic.  This keeps the
     reference harness's byte->API mapping (whole buffer handed to
     dwg_decode as dat.chain/dat.size) while moving the PoC's bytes into a
     different, not-yet-exercised decoder path. */
  memcpy (buf, "AC1021", 6);

  /* The R2007 file header lives shortly after the magic and is a run of
     RS-encoded little-endian values; the sections map and page sizes that
     read_data_section trusts (section->data_size, page comp/offset) are
     derived from these.  Give the fuzzer explicit, UNCLAMPED control of
     the first several 32-bit words after the magic so mutation can drive
     an oversized data_size / out-of-range page offset straight into the
     read_data_section copy loop. */
  {
    size_t off = 0x20; /* past magic + a few header bytes */
    /* Carve controlling 32-bit fields from the tail of the fuzz input and
       scatter them into the early-header region that the R2007 section
       decoder reads.  We do not sanitise these values: the whole point is
       that read_data_section trusts them. */
    size_t src = size > 128 ? size - 64 : 0;
    for (int i = 0; i < 8 && off + 4 <= size && src + 4 <= size; i++)
      {
        memcpy (buf + off, data + src, 4);
        off += 4;
        src += 4;
      }
  }

  memset (&dwg, 0, sizeof (dwg));
  dwg.opts = 0;

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* NEW ROUTE: explicitly initialise the R2007 reader state before the
     decode.  read_r2007_init is in the reachable region and is not called
     by any accepted harness. */
  read_r2007_init (&dwg);

  /* Drive the forced-R2007 buffer through the real public decoder.  This
     dispatches to decode_R2007 -> read_2007_section_* -> read_data_section,
     the H9 parallel site, where section->data_size and per-page sizes from
     the file are trusted for the decompression copy. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}