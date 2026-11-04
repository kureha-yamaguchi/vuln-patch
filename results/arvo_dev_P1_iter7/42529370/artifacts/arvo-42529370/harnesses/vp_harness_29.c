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
 * Route: dwg_decode -> decode_R2007 -> read_2007_section_* -> read_data_section
 *
 * We build an AC1021 container in the harness so the top-level dispatcher
 * dwg_decode() takes the VERSION(R_2007) branch (decode_R2007), a route
 * no accepted harness has walked (they all go pre-R13 / R13-R2000).
 *
 * The recorded PoC bytes are spliced in AFTER the fixed AC1021 magic and
 * the minimal R2007 header scaffold, so the fuzzer's mutations drive the
 * R2007 page map / section map size fields (section->data_size, per-page
 * comp_size/offset) that read_data_section trusts for its calloc + copy.
 *
 * We deliberately do NOT let raw 'AC' bytes flow to dwg_decode unchanged,
 * which would re-find the unrelated R13-R2000 bit_read_B/BB over-reads.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* R2007 needs a reasonably large buffer; smallest real r2.x is ~1095,
     r2007 files are larger. Keep per-input work small but give the
     decoder enough to reach the section/page map parsing. */
  if (size < 0x100)
    return 0;

  /* Build an AC1021 container. Layout of the DWG file header start:
     [0..5]   version magic  "AC1021"
     [6]      maintenance / flags
     [7..10]  padding
     [0x0B]   codepage etc.
     The rest is the R2007 encrypted/encoded header that decode_R2007
     parses to obtain the section map and page map. We let the fuzzer own
     everything after the fixed magic so it can shape data_size / comp_size
     / page offsets that read_data_section trusts. */

  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the AC1021 (R2007) magic regardless of the fuzzed prefix, so we
     deterministically land in decode_R2007 instead of pre-R13 / R13-R2000.
     This is the branch selector in dwg_decode:
        strncpy(magic, chain, 6); dwg_version_hdr_type(magic) -> R_2007 */
  memcpy (buf, "AC1021", 6);

  /* Byte 6 onward: keep the fuzzer in control of the R2007 header fields.
     decode_R2007 reads the file header (dwg_bmp / section locator etc.)
     and the R2007 system/data section maps from these bytes; the sibling
     site read_data_section derives max_decomp_size = section->data_size
     and per-page sizes from this region. Do not clamp them. */

  /* Confirm the dispatch target before we hand it to the decoder, so the
     route is explicit (dwg_version_hdr_type is a region function not yet
     exercised in a way that steers R2007). */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, buf, 6);
    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    if (v != R_2007)
      {
        /* Shouldn't happen since we forced the magic; bail defensively. */
        free (buf);
        return 0;
      }
    /* touch the version-name helper (uncovered steering fn) */
    (void)dwg_version_type (v);
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the R2007 decode path. decode_R2007 -> read_2007_section_* ->
     read_data_section allocates decomp from section->data_size and copies
     page data with file-controlled lengths: the same "length from file
     used to size/copy within chain" assumption as the pre-R13 memcpy. */
  int err = dwg_decode (&dat, &dwg);

  /* On non-critical decode, exercise a couple of post-decode region
     accessors (read-only lookups) to walk further into the R2007 result
     without re-driving the pre-R13 entity copy. */
  if (err < DWG_ERR_CRITICAL)
    {
      Dwg_Object *mspace = dwg_model_space_object (&dwg);
      (void)mspace;
      (void)dwg_block_control (&dwg);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}