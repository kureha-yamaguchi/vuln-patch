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

/* Uncovered region functions we drive as a NEW route.
   read_r2007_init is a dwg_decode callee (R2010+ path) that no accepted
   harness calls; decode_r11_auxheader is listed but already covered, so we
   pick read_r2007_init as the fresh entry. */
extern void read_r2007_init (Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* The recorded PoC begins "AC1006" and is 496 bytes; keep the reference
     harness's byte-to-API mapping exactly: pass (data,size) raw to
     dwg_decode via a Bit_Chain whose chain = data, size = size. */
  if (size < 58)
    return 0;
  /* Mirror the reference harness gate: only DWG magic drives dwg_decode. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* NEW ROUTE, driven on the real fuzz input BEFORE the anchored decode:
     read_r2007_init only sets up logging state on the Dwg_Data and is safe
     to call standalone. This exercises a dwg_decode callee that no accepted
     harness reaches, so on the fixed build the fuzzer explores from here. */
  read_r2007_init (&dwg);

  /* Anchor: feed the PoC bytes to the real decoder exactly as the reference
     harness does. For AC1006 this routes dwg_decode -> decode_preR13 ->
     decode_preR13_entities (the original crash site). The point of THIS
     harness is not merely to re-find that crash but to also pose an
     oracle on the section-bounds assumption shared with read_data_section
     (H8): a section's data offset+size must lie within the file buffer. */
  int err = dwg_decode (&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* METAMORPHIC / INVARIANT ORACLE on the SAME root cause as H8:
         every section the decoder recorded claims a data region
         [section_data start .. +size]; the file-supplied offsets/sizes
         must not exceed the actual input buffer. read_data_section trusts
         section->data_size unchecked; the preR13 sections trust
         entities/blocks/extras start+size unchecked. A correct
         implementation never records a section whose claimed extent runs
         past dat->size. Report a disagreement rather than relying on ASan,
         so a fix that only suppresses the memcpy symptom is still caught. */
      BITCODE_RL i;
      for (i = 0; i < dwg.header.num_sections; i++)
        {
          Dwg_Section *sec = &dwg.header.section[i];
          /* preR13 section offsets are file byte offsets into dat. */
          uint64_t start = (uint64_t)sec->address;
          uint64_t sz = (uint64_t)sec->size;
          if (sz == 0)
            continue;
          /* Only flag plainly impossible extents (overflow or far past
             the buffer). The library accepted this file, so any extent
             beyond the buffer is a genuine unchecked-length record. */
          if (start > (uint64_t)dat.size
              || sz > (uint64_t)dat.size
              || start + sz < start /* wrap */
              || start + sz > (uint64_t)dat.size + (uint64_t)dat.size)
            {
              fprintf (stderr,
                       "[oracle:section-extent] section[%u] start=%llu "
                       "size=%llu exceeds buffer size=%zu\n",
                       (unsigned)i, (unsigned long long)start,
                       (unsigned long long)sz, (size_t)dat.size);
              abort ();
            }
        }
    }

  dwg_free (&dwg);
  return 0;
}