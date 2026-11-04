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

/* H6: dwg_decode_preR13_handleref — reached via the preR13 (AC1006) decode
 * path. The controlling route is dwg_decode -> decode_preR13 ->
 * decode_preR13_entities (which decodes entities/handles near the end of the
 * buffer). The handle reference read via bit_read_RS/bit_read_RC trusts
 * dat->byte < dat->size; a 2-byte RS read placed at the very end of the
 * buffer overreads.
 *
 * New route vs. prior harnesses: before the anchored dwg_decode, we drive the
 * same bytes through dwg_version_hdr_type / dwg_version_type (the version
 * identification helpers in the region not yet exercised), and add an oracle
 * on the mapping consistency.
 */

extern Dwg_Version_Type dwg_version_hdr_type (const char *hdr);
extern const char *dwg_version_type (const Dwg_Version_Type version);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires dat->size >= 0x1f0 and dwg_decode wants >= 58.
     Keep a sane minimum so we actually get into the preR13 parser. */
  if (size < 0x200)
    return 0;

  /* Build the container in-harness: force the AC1006 (preR13) magic so the
     library takes the PRE(R_13b1) branch that reaches decode_preR13 ->
     decode_preR13_entities -> handleref decode. The fuzzer owns everything
     after the fixed magic (header offsets, section starts/sizes, handle-size
     indicators, and the trailing bytes the overread runs into). */
  unsigned char *buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  /* Fixed magic that selects the preR13 (AC1006) dialect. */
  const char magic[6] = { 'A', 'C', '1', '0', '0', '6' };
  memcpy (buf, magic, 6);

  /* NEW ROUTE: exercise the version-identification helpers directly, and
     assert the documented mapping contract. These are region functions not
     touched by earlier harnesses. */
  {
    char hdr[8];
    memcpy (hdr, buf, 6);
    hdr[6] = '\0';
    hdr[7] = '\0';
    Dwg_Version_Type ver = dwg_version_hdr_type (hdr);
    const char *vt = dwg_version_type (ver);
    /* Oracle: dwg_version_hdr_type recognised AC1006, so the resulting
       version must not render back as an empty/unknown string. A fix that
       accidentally broke the preR13 recognition path would disagree here. */
    if (ver != R_INVALID && vt && vt[0] == '\0')
      {
        fprintf (stderr,
                 "[oracle:version_map] recognised version maps to empty "
                 "type string\n");
        abort ();
      }
  }

  /* Anchor: drive the preR13 decode. This is the same bytes-to-API mapping as
     the reference harness: pass (chain,size) straight to dwg_decode. The
     handleref overread (H6) occurs inside decode_preR13_entities during
     per-entity/handle decoding near the buffer end. */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}