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

/* H8: drive the R2004/R2007 compressed-section decode path
 * (decode_R2004/decode_R2007 -> read_data_section), a route the
 * accepted preR13 harnesses never take. The fuzzer owns the file
 * header fields that become section->data_size and page sizes, so
 * the same "trusted length vs. buffer size" assumption can be
 * violated in a different dialect. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough to clear dwg_decode's "dwg too small: < 58" guard and
     to carry a real r2007 header region worth mutating. */
  if (size < 128)
    return 0;

  /* Build an in-memory container. We own the magic + the first part of
     the r2007 file header; we splice the fuzz bytes into the body so the
     r2004/r2007 section/page maps and their data_size fields are
     fuzzer-controlled. Choose AC1021 so dwg_decode routes:
       dwg_decode -> (R_2007) decode_R2007 -> read_system_page /
                     read_data_section -> calloc(data_size) + page copies */

  size_t total = size + 16;
  unsigned char *buf = (unsigned char *)malloc (total);
  if (!buf)
    return 0;

  /* Magic for R2007: "AC1021" then the version terminator layout that
     dwg_version_hdr_type recognises. We overwrite the first 6 bytes with
     the exact magic so the from_version is pinned to R_2007 regardless of
     the fuzzed payload, then let the rest of the file header be fuzzed. */
  memcpy (buf, "AC1021", 6);

  /* Bytes 6..15 of a DWG header carry codepage/app markers; keep them as
     a small fixed scaffold so decode_R2007 proceeds into the section-map
     reading (where data_size lives) instead of bailing on a trivially
     malformed preamble. Copy whatever the fuzzer provides for these but
     keep the magic intact. */
  /* copy fuzz tail after a tiny gap so mutations hit the header interior */
  memcpy (buf + 6, data + 6 <= data + size ? data + 6 : data, 0);

  /* Place the full fuzz input starting right after the 6-byte magic.
     This keeps the recorded-PoC-style mapping (data passed through, no
     length prefix, no re-encoding) while forcing the R2007 branch. The
     r2007 file-header offsets (section map addr/size, page sizes, the
     per-section data_size that read_data_section trusts for its
     calloc/memcpy) all live in this interior and are now owned by the
     fuzzer. */
  memcpy (buf + 6, data + 6 < data + size ? data + 6 : data + size,
          size > 6 ? size - 6 : 0);

  /* Trailing slack so bit_read_* near the end of parsed offsets has a
     little room before the real end; this lets us exercise the copy path
     rather than an early truncation reject. */
  memset (buf + size, 0x20, total - size);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  /* Primary route: in-memory decode of an AC1021 container. On a vulnerable
     build this can overflow inside read_data_section (calloc of a trusted
     data_size then page memcpys that exceed the real input). This is a
     different innermost frame / region path from the preR13 entities copy. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* If decode succeeded enough, touch resolved refs to drive a bit
         further into the r2007-populated structures. */
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  free (buf);

  /* Secondary route: same bytes, but select R2004 (AC1018) so dwg_decode
     routes through decode_R2004 -> read_2004 section machinery, another
     uncovered entry (decode_R2004) sharing the same trusted-length-vs-
     buffer assumption in read_data_section's siblings. */
  if (size >= 6)
    {
      size_t total2 = size + 16;
      unsigned char *buf2 = (unsigned char *)malloc (total2);
      if (buf2)
        {
          memcpy (buf2, "AC1018", 6);
          memcpy (buf2 + 6, data + 6 < data + size ? data + 6 : data + size,
                  size > 6 ? size - 6 : 0);
          memset (buf2 + size, 0x20, total2 - size);

          Dwg_Data dwg2;
          Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
          memset (&dwg2, 0, sizeof (dwg2));
          dat2.chain = buf2;
          dat2.size = total2;
          dat2.byte = 0;
          dat2.bit = 0;

          if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
            dwg_resolve_objectrefs_silent (&dwg2);

          dwg_free (&dwg2);
          free (buf2);
        }
    }

  return 0;
}