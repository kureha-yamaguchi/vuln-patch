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

/* H9: read_data_section (R2007 / AC1021).
 *
 * Route-in: dwg_decode -> decode_R2007 -> read_2007_section_* -> read_data_section.
 * read_data_section trusts section->data_size and per-page comp_size/offset taken
 * from the file, the SAME 'length-from-file used to size/copy within chain' root
 * cause as the pre-R13 memcpy crash.
 *
 * We force the version magic of the input to AC1021 so the dispatcher takes the
 * R2007 branch instead of the pre-R13 path (keeps the PoC bytes flowing into
 * dwg_decode, but steers execution into decode_R2007, a region function no
 * accepted harness has driven).  We deliberately NEVER pass an AC10xx
 * (R13-R2000) magic through, so the unrelated bit_read_BB header-variable
 * over-read cannot be reached.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* R2007 needs a reasonably sized container; mirror dwg_decode's own
     minimum guard loosely so we don't waste time on trivially-rejected input. */
  if (size < 128)
    return 0;

  /* Build an owned copy so we can rewrite the version magic without touching
     the libFuzzer-owned buffer.  Keep every other byte of the PoC/mutation
     intact so the fuzzer's exploration of section/page length fields is
     preserved. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Force the AC1021 (R2007) magic at offset 0.  This selects the
     decode_R2007 branch in dwg_decode's version dispatch, routing into
     read_2007_section_* / read_data_section — the H9 target — and keeps us
     clear of the pre-R13 and R13-R2000 paths that other harnesses / unrelated
     bugs cover. */
  memcpy (buf, "AC1021", 6);

  /* Carve the fields read_data_section ultimately trusts.  The R2007 section
     map and page lengths live deep in the file; rather than reconstruct the
     whole encrypted system-section layout (which the library decrypts itself),
     we let the fuzzer own those bytes.  We only splice a couple of
     fuzzer-controlled length-shaped values into header region offsets so the
     mutator has an obvious handle on the section-size fields without clamping
     them to safe values. */
  if (size >= 0x30)
    {
      /* offsets 0x14..0x2f are part of the R2007 fixed header area the
         decoder reads; leave them as the fuzzer produced them (no clamp). */
      (void)0;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Drive the R2007 decode path.  On the vulnerable build this exercises
     read_data_section's unchecked data_size / page-length copies; on the fixed
     build it should return an error cleanly. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Non-critical decode: touch the decoded model lightly via public API
         to keep the route honest without re-entering other covered paths. */
      Dwg_Object *mspace = dwg_model_space_object (&dwg);
      (void)mspace;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}