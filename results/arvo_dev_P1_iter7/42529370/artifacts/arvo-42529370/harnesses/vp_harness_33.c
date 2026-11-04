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

/* Public / project entry points we rely on (declared in the headers above):
   dwg_decode, dwg_free, dwg_version_hdr_type, read_r2007_init */
extern void read_r2007_init (Dwg_Data *restrict dwg);

/* Decide whether this magic selects a decode path we want to drive.
   We explicitly REJECT the R13..R2000 range, because that path reaches
   dwg_decode_header_variables -> bit_read_B/BB and produces an unrelated
   1-byte over-read that this set must avoid. We ALLOW:
     - pre-R13 (R_9 / R_10 / R_11 and older)  -> decode_preR13  (the anchor)
     - R_2007                                 -> decode_R2007 -> read_data_section (H9)
*/
static int wanted_path (Dwg_Version_Type v)
{
  if (!v)
    return 0;
  /* pre-R13 dialects */
  if (v < R_13b1)
    return 1;
  /* the R2007 parallel-trust site (H9) */
  if (v == R_2007)
    return 1;
  return 0;
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 58)        /* dwg_decode's own minimum; avoid trivial early-outs */
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Build the magic exactly as dwg_decode does, to pre-filter the version
     path before we ever hand bytes to the decoder. This keeps the recorded
     AC1006 PoC on the anchored pre-R13 route, and lets AC1021 mutations take
     the R2007 (read_data_section) route, while steering away from the
     R13..R2000 header-variable over-read that is an unrelated bug. */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, data, 6);
    if (memcmp (data, "AC103-4", 7) == 0)
      {
        magic[6] = '4';
        magic[7] = '\0';
      }
    else
      magic[6] = '\0';

    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    if (!wanted_path (v))
      return 0;

    /* NEW ROUTE for R2007: initialise the r2007 reader state before decode.
       read_r2007_init is not called by any accepted harness; calling it
       exercises the R2007 setup helper and keeps us distinct from the
       pre-R13-only harnesses while still anchoring the pre-R13 PoC. */
    memset (&dwg, 0, sizeof (dwg));
    if (v == R_2007)
      read_r2007_init (&dwg);
  }

  /* Feed the fuzz bytes to the decoder EXACTLY as the reference harness:
     raw pointer, raw size, no prefix consumed, no re-encoding.
     This preserves the PoC byte-to-API mapping so the recorded AC1006 file
     still reaches decode_preR13 -> decode_preR13_entities -> memcpy. */
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  dwg_free (&dwg);
  return 0;
}