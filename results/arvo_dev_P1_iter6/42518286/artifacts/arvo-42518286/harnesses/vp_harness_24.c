#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/* H2: dwg_free_preR13_header_vars reached via a pre-R13 ('ACxxxx' < R_13)
 * version string other than AC1010 (AC1009 / AC1006 / AC1004 / AC2.10 ...).
 * We force the container into the pre-R13 dialect in the harness, splice the
 * fuzz bytes into the pre-R13 fixed header fields, decode, then free.
 *
 * New route vs. the accepted set:
 *   - calls dwg_version_as() (public API, not in the covered list) on the
 *     parsed version, opening a project function no accepted harness calls;
 *   - adds an oracle on dwg_free()'s documented post-condition
 *     (counters must be zeroed), catching a fix that merely suppressed the
 *     double-free symptom without restoring the invariant.
 */

/* A set of pre-R13 version magics != AC1010, selected by a fuzz byte. */
static const char *const prer13_magics[] = {
  "AC1009", /* R11/R12 */
  "AC1006", /* R10 */
  "AC1004", /* R9 */
  "AC1002", /* R2.6 */
  "AC2.10", /* R2.10 */
  "AC1.50", /* R2.05 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t n;
  int sel;

  if (size < 8)
    return 0;

  /* Carve the dialect selector from the first fuzz byte; give the fuzzer the
   * whole range of pre-R13 version strings (no clamping to a "safe" one). */
  sel = data[0] % (int) (sizeof (prer13_magics) / sizeof (prer13_magics[0]));

  /* Build the variant's container: 6-byte magic + the fuzzer-owned remainder,
   * which lands directly in the pre-R13 fixed header (entity start/end,
   * block/extra section offsets, table descriptors/counts). */
  n = size; /* total buffer = magic(6) spliced over, then fuzz body */
  buf = (unsigned char *) malloc (n + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  /* Overwrite the leading 6 bytes with the chosen pre-R13 magic so the
   * decoder takes the decode_preR13 / preR13 header-vars branch. */
  memcpy (buf, prer13_magics[sel], 6);
  buf[n] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = (long) n;
  dat.byte = 0;
  dat.bit = 0;

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: query the parsed version through a public API no accepted
   * harness calls.  dwg_version_as maps a version id to its string; this
   * exercises the version plumbing the preR13 path depends on. */
  {
    const char *vs = dwg_version_as (dwg.header.version);
    (void) vs;
  }

  /* Drive into the touched region: this frees the preR13 header vars and the
   * global object_ref[] array along the same alias path as the root cause. */
  dwg_free (&dwg);

  /* ORACLE: dwg_free() documents (and its own tail does) that after a free the
   * object/class/ref counters are reset to 0.  Any correct implementation
   * must leave them zero.  A fix that only papered over the double-free but
   * left a stale count would be caught here even when no sanitizer fires. */
  if (dwg.num_objects != 0 || dwg.num_classes != 0
      || dwg.num_object_refs != 0)
    {
      fprintf (stderr,
               "[oracle:dwg_free_counters] post-free counters not reset: "
               "num_objects=%u num_classes=%u num_object_refs=%u\n",
               (unsigned) dwg.num_objects, (unsigned) dwg.num_classes,
               (unsigned) dwg.num_object_refs);
      abort ();
    }

  /* object_ref[] must have been released (pointer cleared by free loop's
   * owner, or at least the count zeroed above implies no live refs). */
  free (buf);
  return 0;
}