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
 * H9: read_data_section in the R2007 (AC1021) decoder.
 *
 * Root cause under test: the pre-R13 decoder trusts section bounds taken from
 * the file header and copies that many bytes without clamping to dat->size.
 * read_data_section is the parallel site: it allocates from section->data_size
 * and copies per-page data using sizes read from the file.  We open the R2007
 * route (decode_R2007), which NO accepted harness in this set walks, by forcing
 * the 'AC1021' magic so dwg_decode dispatches to decode_R2007 instead of the
 * pre-R13 path.
 *
 * To keep the recorded PoC (an AC1006 pre-R13 file) a valid seed, we preserve
 * the reference harness's byte-to-API mapping: whenever the input already
 * starts with "AC" we feed (data,size) straight to dwg_decode exactly as the
 * reference harness does.  Only when the fuzzer mutates the magic away do we
 * splice in the R2007 container so it starts inside the right dialect.
 *
 * We explicitly steer AWAY from the R13..R2000 header-variables path
 * (decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_BB), which
 * produced unrelated 1-byte over-reads: we only let through magics that select
 * either the pre-R13 anchor or the R2007 sibling route.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 64)
    return 0;

  /* The reference harness only decodes when chain[0..1] == "AC". */
  int looks_ac = (size > 2 && data[0] == 'A' && data[1] == 'C');

  /* Decide which route to take based on the magic the fuzzer presents. */
  int is_preR13 = 0;   /* AC1.xx / AC2.xx / AC1002..AC1009 */
  int is_r2007 = 0;    /* AC1021 */

  if (looks_ac)
    {
      /* Keep the PoC mapping intact: pre-R13 magics go straight through. */
      if (size >= 6)
        {
          if (memcmp (data, "AC1006", 6) == 0   /* R10 - the PoC */
              || memcmp (data, "AC1004", 6) == 0 /* R9  */
              || memcmp (data, "AC1003", 6) == 0 /* R2.6 */
              || memcmp (data, "AC1002", 6) == 0 /* R2.5 */
              || memcmp (data, "AC1009", 6) == 0 /* R11/R12 */
              || memcmp (data, "AC1.50", 6) == 0
              || memcmp (data, "AC2.10", 6) == 0)
            is_preR13 = 1;
          else if (memcmp (data, "AC1021", 6) == 0) /* R2007 */
            is_r2007 = 1;
        }
    }

  /*
   * If the fuzzer produced neither of our two target dialects, synthesize an
   * R2007 container so it starts inside the sibling route instead of drifting
   * into the R13..R2000 header-variables stage (the unrelated bit_read_BB bug).
   * We overwrite only the 6-byte magic and leave the rest of the fuzz bytes to
   * populate the R2007 system/section/pages maps that read_data_section trusts.
   */
  unsigned char *buf = NULL;
  const unsigned char *chain;
  size_t chain_size;

  if (is_preR13 || is_r2007)
    {
      /* Direct route: identical byte-to-API mapping as the reference. */
      chain = data;
      chain_size = size;
    }
  else
    {
      /* Build the R2007 variant container around the fuzz bytes. */
      buf = (unsigned char *)malloc (size + 1);
      if (!buf)
        return 0;
      memcpy (buf, data, size);
      buf[size] = '\0';
      /* Force AC1021 so dwg_decode -> decode_R2007 -> read_2007_section_*
         -> read_data_section.  The fuzzer owns the R2007 header, the
         sections map, page offsets, comp_size and data_size that
         read_data_section copies/allocates from. */
      memcpy (buf, "AC1021", 6);
      chain = buf;
      chain_size = size;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)chain;
  dat.size = chain_size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the decode. For AC1021 this walks decode_R2007 and into
     read_data_section; for the pre-R13 anchor it reproduces the known site. */
  int err = dwg_decode (&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* Re-entrant exploration on a successfully decoded doc: touch the
         section-info driven bookkeeping that the R2007 path sets up. */
      (void)dwg_resolve_objectrefs_silent;
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  if (buf)
    free (buf);
  return 0;
}