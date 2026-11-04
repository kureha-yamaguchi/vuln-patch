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
 * H2: decode_preR13_entities reached for the EXTRAS section.
 *
 * Route: dwg_decode -> (PRE R_13b1) decode_preR13 -> decode_preR13_section
 *        (SECTION_EXTRA) -> decode_preR13_entities with
 *        extras_start/extras_size derived from the file header.
 *
 * Root cause: extras_start/extras_size are only masked to 24 bits
 * (&0xffffff) and never bounded against dat->size, so the section-level
 * copy of `size = extras_end - extras_start` bytes overruns the buffer.
 *
 * We anchor on the reference harness bytes-to-API mapping: pass the fuzz
 * bytes as the DWG buffer to dwg_decode. We only pin the first bytes to
 * the AC1006 magic so the PRE(R_13b1) branch is always taken, and we
 * leave the header region (including the extras_start/extras_size spec
 * fields) fully under fuzzer control so it can drive out-of-range extras
 * bounds. Everything past the forced magic is raw fuzz payload.
 */

/* AC1006 == R_11 preR13. */
static const char MAGIC[6] = { 'A', 'C', '1', '0', '0', '6' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* decode_preR13 bails if dat->size < 0x1f0; also dwg_decode needs >= 58.
     Require a bit more so we actually reach the entities/extras path. */
  if (size < 0x200)
    return 0;

  /* Build the container in the harness: fixed AC1006 magic, then splice
     the whole remaining fuzz payload verbatim so the header spec fields
     (blocks_start/size, extras_start/size read at byte 0x06, dwg_size,
     numentities, section headers, header variables) are all fuzzer-owned. */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  memcpy (buf, MAGIC, sizeof (MAGIC)); /* force the preR13 dialect */

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Drive the real decoder. The extras-section overread (H2) happens
     inside decode_preR13_entities with EXTRAS_SECTION_INDEX when the
     fuzzer supplies extras_start/extras_size that place the section
     past dat->size. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}