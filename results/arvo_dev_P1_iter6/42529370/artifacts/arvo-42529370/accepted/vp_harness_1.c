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
 * H2: decode_preR13 root-cause harness.
 *
 * The recorded PoC is an AC1006 (preR13) DWG whose header fields
 * dwg_size / blocks_size / extras_size feed the entities_start /
 * entities_end span that decode_preR13 hands to decode_preR13_entities
 * unvalidated against dat->size. The per-entity memcpy then reads past
 * the end of the input buffer.
 *
 * We anchor on exactly the PoC's bytes-to-API mapping: the reference
 * harness wraps (data,size) in a Bit_Chain and calls dwg_decode when the
 * first two bytes are 'A','C'. We do the same here, but we FORCE the
 * AC1006 preR13 dialect by stamping the magic, so the fuzzer always starts
 * inside the right branch (decode_preR13), and let it mutate the header
 * size/offset fields that drive the overflow.
 *
 * We do NOT clamp the controlling size fields: the whole point is to let
 * the fuzzer drive entities_end - entities_start (dwg_size) and the
 * blocks/extras spans to values that violate decode_preR13's
 * "start+size <= dat->size" assumption.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* decode_preR13 requires dat->size >= 0x1f0, and dwg_decode requires
     dat->size >= 58. Give the fuzzer a sane floor so it starts inside the
     preR13 header-variable / entity decode rather than bailing early. */
  if (size < 0x200)
    return 0;

  /* Own copy so we can stamp the magic/version without touching libfuzzer's
     buffer, and so the chain stays valid for the whole decode. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the AC1006 preR13 dialect: this selects the PRE(R_13b1) branch in
     dwg_decode -> decode_preR13. Byte 6 must terminate the 6-char version
     string so dwg_version_hdr_type("AC1006") resolves. Everything after
     byte 6 (including the header size fields at 0x06..) is left to the
     fuzzer so dwg_size / blocks_size / extras_size vary freely. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '0';
  buf[5] = '6';

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Drive the real decoder: dwg_decode -> decode_preR13 ->
     decode_preR13_entities, the exact faulting chain. The header size
     fields the fuzzer mutated are consumed by decode_preR13's unvalidated
     start+size arithmetic. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}