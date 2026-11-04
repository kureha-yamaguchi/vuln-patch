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
 * H2 harness: decode_preR13_entities reached for the BLOCKS section via
 * decode_preR13 -> decode_preR13_section(SECTION_BLOCK).
 *
 * To reach the BLOCKS path (rather than the PRE(R_2_0b) early-return seen in
 * the recorded PoC), we must select an R_10/R_11 version so that decode_preR13
 * does NOT "return error" at the PRE(R_2_0b) block but instead continues into
 * decode_preR13_section(SECTION_BLOCK), which recomputes a size from
 * blocks_start/blocks_size and passes it to decode_preR13_entities.
 *
 * We build a pre-R13 container in-memory: a fixed magic selecting an R_10/R_11
 * dialect, and splice the fuzzer-controlled bytes into the header region so the
 * blocks_start/blocks_size (and everything else the header.spec reads) are
 * attacker-controlled. The actual DWG header layout is complex, so rather than
 * hand-assemble every field, we keep the magic fixed and hand the rest of the
 * raw bytes straight to the decoder: libFuzzer mutations explore the header
 * field space, and the whole point (unvalidated blocks_size vs dat->size) is
 * driven by whatever those bytes happen to be.
 *
 * Mapping to the reference harness: dat.chain = buffer, dat.size = len, then
 * dwg_decode(&dat,&dwg). Same bytes-to-API mapping as llvmfuzz.c for the DWG
 * branch, so the recorded PoC remains a valid seed (its 'AC1006' prefix is
 * overwritten here with an R_10/R_11 magic to force the BLOCKS branch, but the
 * remaining body bytes still drive the same decode machinery).
 */

/* Candidate pre-R13 magics that are NOT PRE(R_2_0b) so the BLOCKS section runs.
   R_10 is "AC1002", R_11/R_12 is "AC1009". We pick one from a fuzz byte. */
static const char *const magics[] = {
  "AC1009", /* R_11/R_12 */
  "AC1004", /* R_9 */
  "AC1006", /* R_10 */
  "AC1002", /* R_2.6 era */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails at dat->size < 58; decode_preR13 bails at dat->size
     < 0x1f0. We need a buffer large enough to get past those checks and into
     the entities/blocks machinery. */
  const size_t MIN = 0x200;
  if (size < MIN + 1)
    return 0;

  /* First byte selects the pre-R13 dialect (force non-R_2_0b-early-return). */
  unsigned sel = data[0] % (sizeof (magics) / sizeof (magics[0]));
  const char *magic = magics[sel];

  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  /* Build the container: fixed magic + fuzz-controlled remainder.
     The header fields that matter (blocks_start/blocks_size, entities region,
     header variables, section headers) all live inside this buffer and are
     thus directly owned by the fuzzer. */
  size_t buflen = plen + 6; /* room for 6-byte magic we overlay */
  if (buflen < MIN)
    buflen = MIN;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memset (buf, 0, buflen + 1);

  /* Copy fuzz payload as the body, then overwrite the first 6 bytes with the
     chosen magic so dwg_version_hdr_type selects the pre-R13 path we want. */
  memcpy (buf, payload, plen < buflen ? plen : buflen);
  memcpy (buf, magic, 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode path: dwg_decode -> decode_preR13 ->
     decode_preR13_section(SECTION_BLOCK) -> decode_preR13_entities, where the
     blocks region size is used unchecked against dat->size. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}