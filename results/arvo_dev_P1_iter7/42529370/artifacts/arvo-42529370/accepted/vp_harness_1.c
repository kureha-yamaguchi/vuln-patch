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
 * H2: decode_preR13_entities, the EXTRAS section.
 *
 * Root cause: decode_preR13 reads extras_start/extras_size from the pre-R13
 * header, masks the size to 24 bits but never checks start+size against
 * dat->size, then hands those bounds to decode_preR13_entities, which copies
 * that many bytes with memcpy. The crash site is the entities memcpy; the
 * sibling here is the THIRD call of the same function, for the EXTRAS section.
 *
 * To reach the extras pass, decode_preR13 must first get past the entities
 * pass and the blocks pass without returning a critical error, which means we
 * need a plausible R10 ("AC1006") container. We build that container in the
 * harness and splice the fuzzer-controlled extras_start / extras_size into
 * the pre-R13 header fields, letting libFuzzer mutate the whole range so the
 * EXTRAS bounds go out of range.
 *
 * The container is driven through the real public API dwg_decode(), exactly
 * the way the reference llvmfuzz.c does: dat.chain = data, dat.size = size,
 * no re-encoding. We do NOT hard-code the PoC; the fuzzer owns the bytes we
 * splice and the tail payload.
 *
 * Pre-R13 header layout (see decode_preR13 / header.spec): the header is read
 * starting at dat->byte = 0x06, and the file begins with the 6-byte version
 * magic. We keep the magic fixed to "AC1006" (R10) so the decode_preR13 path
 * is taken, and place the extras_start / extras_size fields at their known
 * header offsets by letting them be carved from the fuzz input at the right
 * positions. Because the exact spec offsets differ per version, we give the
 * fuzzer control over a window of the header region rather than a single
 * field, so mutation can discover the field that drives extras_end past EOF.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* decode_preR13 rejects dat->size < 0x1f0; also dwg_decode rejects < 58.
     Give ourselves enough room to hold a real header plus a tail. */
  const size_t MIN = 0x200;
  if (size < MIN)
    return 0;

  /* Build a mutable copy of the whole input so we can impose the fixed
     version magic that selects the R10 (decode_preR13) branch, while still
     letting the fuzzer own every other byte -- including the pre-R13 header
     fields that carry extras_start / extras_size, blocks_start / blocks_size,
     entities bounds, dwg_size and numentities. */
  unsigned char *buf = (unsigned char *)malloc(size);
  if (!buf)
    return 0;
  memcpy(buf, data, size);

  /* Fixed version magic: AC1006 == R10. This forces the PRE(R_13b1) path in
     dwg_decode -> decode_preR13, and for R10 the entities section bounds come
     from the header (numentities + entities_start/end) and the blocks/extras
     sections are read via decode_preR13_section/entities with header-derived
     bounds. Keeping the magic fixed means the fuzzer starts inside the right
     dialect instead of having to rediscover it. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '0';
  buf[5] = '6';

  /* Everything after the magic (including the header variable region that
     holds blocks_start/blocks_size, extras_start/extras_size, dwg_size and
     the entity streams) is left to the fuzzer. We deliberately do NOT clamp
     extras_start/extras_size to safe values -- the whole point of H2 is to
     let the EXTRAS section bounds exceed dat->size and drive the unchecked
     memcpy in decode_preR13_entities (EXTRAS_SECTION_INDEX). */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset(&dwg, 0, sizeof(dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Drive the real decoder. This walks:
       dwg_decode -> decode_preR13
         -> decode_preR13_entities(ENTITIES)   (the PoC's own site)
         -> decode_preR13_section(SECTION_BLOCK) -> ... (BLOCKS)
         -> decode_preR13_entities(EXTRAS)       (H2 target)
     If the entities/blocks passes return non-critical, the extras pass runs
     with header-trusted extras_start/extras_end and performs the same
     unchecked memcpy over the input chain. */
  (void)dwg_decode(&dat, &dwg);

  /* dwg_free releases whatever the decoder owns. dat.chain (our buf) is not
     owned by the library in this path, so we free it ourselves afterwards. */
  dwg_free(&dwg);
  free(buf);

  return 0;
}