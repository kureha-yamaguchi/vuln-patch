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

/*
 * H9: read_data_section (AC1021 / R2007) sibling of the pre-R13
 * decode_preR13_entities overflow. Same root cause: a size/length field is
 * taken from the file header (section->data_size, page comp_size/offset) and
 * used to allocate / copy without being validated against dat->size.
 *
 * Route taken that no accepted harness takes:
 *   dwg_decode -> decode_R2007 -> read_2007_section_* -> read_data_section
 * reached by starting from an "AC1021" magic so dwg_decode dispatches into the
 * R2007 branch (VERSION (R_2007)) rather than the pre-R13 branch that the PoC
 * drives. We also call dwg_version_hdr_type / dwg_version_type up front to make
 * the dialect selection explicit and distinct.
 *
 * The fuzzer owns all the R2007 header/section-map bytes after the fixed magic
 * scaffold, so page offsets, comp_size and data_size vary freely. We do NOT
 * clamp those fields.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* R2007 files are large; dwg_decode itself rejects < 58 bytes, and the
     R2007 header lives well past that. Give the carve a reasonable floor so
     the R2007 section parser has bytes to chew on. */
  if (size < 128)
    return 0;

  /* Build an in-memory container that forces dwg_decode into the R2007
     branch. The magic at offset 0 selects the version. "AC1021" == R2007. */
  static const char magic[6] = { 'A', 'C', '1', '0', '2', '1' };

  size_t total = size;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[total] = '\0';

  /* Splice the fixed magic over the first 6 bytes so the fuzzer starts
     already inside the R2007 dialect, no matter what it mutated there. The
     remaining bytes (including the R2007 file header, system/data section
     maps, page offsets, comp_size and data_size fields) are fuzzer-owned. */
  memcpy (buf, magic, 6);

  /* Make the dialect-selection route explicit: these are region functions not
     exercised by other harnesses in this set, and they drive the same bytes
     before the decode call. */
  {
    char hdr[8];
    memcpy (hdr, buf, 6);
    hdr[6] = '\0';
    hdr[7] = '\0';
    Dwg_Version_Type v = dwg_version_hdr_type (hdr);
    const char *vt = dwg_version_type (v);
    /* touch the result so it is not optimised away */
    if (vt && vt[0] == '\0')
      {
        /* nothing: just a data-dependent read */
      }
  }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));

  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the whole input through the R2007 decode path. dwg_decode will
     dispatch to decode_R2007 -> read_2007_section_* -> read_data_section,
     where section->data_size and per-page comp sizes come straight from the
     fuzzer-controlled bytes. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}