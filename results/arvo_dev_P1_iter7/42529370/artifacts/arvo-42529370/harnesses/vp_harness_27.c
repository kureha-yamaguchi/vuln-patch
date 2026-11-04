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
 * H9 harness: read_data_section (AC1021 / R2007), route
 *   dwg_decode -> decode_R2007 -> read_2007_section_* -> read_data_section
 *
 * Root cause under test: a section length taken from the file header is
 * trusted when positioning / copying within the chain. read_data_section
 * allocates `decomp` from section->data_size and later copies per-page data
 * with file-controlled sizes. We want the fuzzer to explore the R2007
 * decode path where those lengths come straight from the input.
 *
 * Anchoring note: the reference harness feeds (data,size) to dwg_decode
 * unchanged when the first two bytes are 'A','C'. We keep that mapping
 * exactly for the PoC (AC1006 -> pre-R13 path still reproduces the original
 * crash), but we *rewrite the version magic* to AC1021 so the dispatcher
 * takes the decode_R2007 branch instead of decode_preR13 / the R13-R2000
 * header-variables path that produced the unrelated bit_read_BB over-read.
 *
 * By forcing the magic to AC1021 we deliberately steer execution away from
 * both the already-covered pre-R13 memcpy site AND the R13-R2000
 * dwg_decode_header_variables stage, into decode_R2007 (a region function
 * not yet exercised by this set).
 */

/* AC1021 magic = DWG version R_2007 */
static const char R2007_MAGIC[6] = { 'A', 'C', '1', '0', '2', '1' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode bails if size < 58; R2007 needs a lot more structure but the
     decode path still reads header/section-map fields from the chain. */
  if (size < 128)
    return 0;

  /* Build the R2007 container in the harness: copy the fuzz bytes and splice
     the fixed AC1021 magic over the first 6 bytes so the dispatcher routes
     into decode_R2007. Everything after byte 6 (header fields, the R2007
     system/data page map, the per-page comp_size / data_size that drive
     read_data_section's calloc and copies) is owned by the fuzzer. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  memcpy (buf, R2007_MAGIC, sizeof (R2007_MAGIC));
  buf[size] = '\0';

  /* Sanity: only proceed if this really decodes as R2007, so we do not drift
     back into other version paths that other harnesses already cover. */
  if (dwg_version_hdr_type ((const char *)buf) != R_2007)
    {
      free (buf);
      return 0;
    }

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Drive the R2007 decode path. This reaches decode_R2007 and, inside it,
     read_2007_section_* -> read_data_section, where section->data_size and
     the per-page sizes come straight from `buf`. The fuzzer mutates those
     fields freely, so an oversized / mismatched page size exercises the same
     "length from file used to size an allocation and copy" assumption as the
     pre-R13 memcpy crash, but at a parallel site in a different decoder. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}