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

/* Drive H5: AC1006 preR13 DWG -> dwg_decode -> decode_preR13 ->
   decode_preR13_entities loop -> per-entity decode (decode_entity_preR13).
   The entity type/size and header-variable derived entities_end/dwg_size are
   fuzzer-controlled so per-entity reads can walk past the section bounds.
   Then open a NEW route: dwg_resolve_objectrefs_silent over the populated
   object/ref vectors (not exercised by prior harnesses). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires dat->size >= 0x1f0 to get past the HEADER guard,
     and dwg_decode requires >= 58. Build a buffer big enough and splice the
     fuzz bytes into the header-variable / entity region. */
  const size_t MINSZ = 0x220;
  size_t bufsz;
  unsigned char *buf;

  if (size < 16)
    return 0;

  bufsz = size < MINSZ ? MINSZ : size;
  /* round up a little to give the entities section slack */
  bufsz += 64;

  buf = (unsigned char *)malloc (bufsz + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, bufsz); /* spaces, like the PoC padding */

  /* Fixed magic selecting the PRE(R_13b1) preR13 AC1006 path. */
  memcpy (buf, "AC1006", 6);

  /* Splice the fuzzer-owned bytes starting at offset 6, which is where
     decode_preR13 begins reading header.spec (dat->byte = 0x06). This lets
     the fuzzer own blocks_start/size, extras_start/size, the header
     variables (incl. dwg_size which becomes entities_end), and ultimately the
     per-entity type/size bytes inside the entities section. Do NOT clamp the
     controlling fields - hand libFuzzer the full range. */
  {
    size_t copy = size;
    if (6 + copy > bufsz)
      copy = bufsz - 6;
    memcpy (buf + 6, data, copy);
  }

  buf[bufsz] = '\0';

  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = bufsz;
    dat.byte = 0;
    dat.bit = 0;

    /* Anchor: the same bytes-to-API mapping as the reference harness -
       pass the buffer straight to dwg_decode. This reaches decode_preR13 and
       the per-entity decode where the overread lives. */
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* NEW ROUTE: walk the object/ref vectors that the preR13 entity
           decode populated. Prior harnesses stop at dwg_decode; this pass
           re-traverses the trusted counts/refs that the same unvalidated
           file fields produced. */
        dwg_resolve_objectrefs_silent (&dwg);
      }

    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}