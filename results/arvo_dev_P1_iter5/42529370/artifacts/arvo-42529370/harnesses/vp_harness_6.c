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
 * H6: dwg_decode pre-R13 version dispatch.
 *
 * Root cause under test: dwg_decode blindly branches into decode_preR13 for
 * any PRE(R_13b1) magic and only enforces dat->size >= 58, trusting that the
 * pre-R13 header-length fields (entities_start/end, blocks, extras) describe a
 * region inside the buffer.  decode_preR13 -> decode_preR13_entities then
 * memcpy()'s size = entities_end - entities_start bytes with no validation
 * against dat->size.
 *
 * New route vs the anchored reference harness:
 *   - We own the 6-byte magic/version field at offset 0 and let the fuzzer
 *     choose among AC1006 / AC1009 / AC1.40 / AC1.50 / AC1.2 etc., so the
 *     version dispatch in dwg_decode selects different pre-R13 dialects, each
 *     reaching a different size-trusting entities path.
 *   - Before the anchored dwg_decode call we exercise project functions not
 *     used by the accepted set: dwg_version_struct() and dwg_version_type()
 *     on the freshly classified version, driving the real version-dispatch
 *     machinery on fuzzer-controlled magic.  On the fixed build (where the
 *     overflow is gone) the whole harness runs and the fuzzer continues to
 *     explore from there.
 *
 * We pass (data, size) to dwg_decode exactly as the reference harness does
 * (chain = data, size = size, no re-encoding), only pre-splicing a chosen
 * pre-R13 magic prefix so the fuzzer starts inside the right dialect.
 */

/* Candidate pre-R13 magic strings; the fuzzer picks one via the first byte. */
static const char *const PRE13_MAGICS[] = {
  "AC1006", /* PoC dialect (R_2_0b family) */
  "AC1009", /* R_12 */
  "AC1004", /* R_9  */
  "AC1002", /* R_2.6 */
  "AC1.50", /* R_11 */
  "AC1.40", /* R_10 */
  "AC1.2 ", /* very early */
  "AC2.10", /* R_2_10 */
};
#define NUM_MAGICS (sizeof (PRE13_MAGICS) / sizeof (PRE13_MAGICS[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t i;
  int magic_sel;

  /* dwg_decode bails below 58 bytes; need room to reach the pre-R13 header
     parsing that computes the unvalidated entities/blocks/extras ranges. */
  if (size < 64)
    return 0;

  /* Carve the dialect selector from the first byte, give the whole range. */
  magic_sel = data[0] % (int)NUM_MAGICS;

  /* Build the container in the harness: own the 6-byte magic field, splice
     the fuzz bytes (payload) into the rest.  We keep the fuzz bytes verbatim
     after the magic so a mutated PoC still drives the same header fields. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Overwrite the first 6 bytes with the chosen pre-R13 magic so the version
     dispatch in dwg_decode takes a specific PRE(R_13b1) branch. */
  for (i = 0; i < 6; i++)
    buf[i] = (unsigned char)PRE13_MAGICS[magic_sel][i];

  /* --- new route work: drive the version-dispatch machinery directly on the
     fuzzer-chosen magic before the anchored decode.  These functions are not
     called by any accepted harness. --- */
  {
    char magic[8];
    Dwg_Version_Type ver;
    const struct dwg_versions *vs;
    const char *vt;

    memcpy (magic, buf, 6);
    magic[6] = '\0';
    magic[7] = '\0';

    ver = dwg_version_hdr_type (magic);
    vs = dwg_version_struct (ver);  /* not exercised elsewhere */
    vt = dwg_version_type (ver);
    /* Consume the results so the compiler keeps the calls. */
    if (vs && vt && vt[0] == '\0' && ver == DWG_VERSION_UNKNOWN)
      {
        /* nothing: purely to use the values */
      }
  }

  /* --- anchored call: same bytes-to-API mapping as the reference harness --- */
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}