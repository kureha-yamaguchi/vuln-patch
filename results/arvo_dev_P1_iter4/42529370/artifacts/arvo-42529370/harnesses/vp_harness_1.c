#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/* H2: decode_preR13_entities via the EXTRAS_SECTION_INDEX path.
 *
 * Route: dwg_decode -> decode_preR13 -> decode_preR13_section(SECTION_EXTRA,...)
 *        -> decode_preR13_entities(extras_start, extras_end, EXTRAS_SECTION_INDEX)
 *
 * To avoid the PRE(R_2_0b) early 'return error' that short-circuits the PoC
 * (AC1006) path right after ENTITIES_SECTION_INDEX, we emit a pre-R13 magic
 * that is >= R_2_0b (AC1009 == R12). That keeps execution flowing into the
 * BLOCK/EXTRA sections, where extras_start/extras_size (fuzzer-owned, masked
 * only to 0xffffff) drive the same unvalidated size->memcpy copy.
 *
 * The header fields are read inside decode_preR13 starting at dat->byte = 0x06
 * via header.spec; the fuzzer owns those bytes directly (we splice the whole
 * payload after the magic), so extras_start/extras_size and the per-entity
 * sizes are all fuzzer-controlled and NOT clamped to anything safe here.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; give a comfortable minimum so we
     actually reach the header-variable / section decode and the entity loop. */
  if (size < 0x200)
    return 0;

  /* Build the container in the harness: fixed pre-R13 magic (>= R_2_0b),
     then splice the fuzz bytes into the rest so the header fields
     (blocks_start/size, extras_start/size at offset 0x06+) are fuzzer-owned. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the magic to AC1009 (R12, a pre-R13 version >= R_2_0b). This takes
     the PRE(R_13b1) branch in dwg_decode (-> decode_preR13) but NOT the
     PRE(R_2_0b) early return, so the extras section path is reachable. */
  static const char magic[6] = { 'A', 'C', '1', '0', '0', '9' };
  memcpy (buf, magic, 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));

  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Same bytes-to-API mapping as the reference harness: feed the raw buffer
     straight into dwg_decode as a DWG input. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* decode succeeded far enough; nothing further to assert for this site. */
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}