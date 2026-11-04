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

/* H2: dwg_free_header_vars
 *
 * Root cause: handle-ref pointers stored in header vars alias allocations
 * also registered in dwg->object_ref[], so dwg_free double-frees.
 * The patch only hardened the pre-R13 spec; the R13+ free routine
 * dwg_free_header_vars makes the identical unique-ownership assumption.
 *
 * Route: feed an R13+ version string (AC1012 / AC1014 / AC1015 ...) so that
 * dwg->header.version >= R_13, drive dwg_decode through the public API, and
 * then dwg_free selects dwg_free_header_vars.
 *
 * We keep the reference harness's byte mapping: (data,size) go straight into
 * a Bit_Chain with no re-encoding. We only overwrite the leading version
 * magic so the decoder is steered onto the R13+ branch, while leaving the
 * remainder of the fuzzed bytes (the controlling header-var handle fields and
 * object_ref contents) fully in libFuzzer's control.
 */

/* Candidate R13+ version magics (6 ascii chars each). */
static const char *const r13plus_magics[] = {
  "AC1012", /* R13 */
  "AC1014", /* R14 */
  "AC1015", /* R2000 */
  "AC1018", /* R2004 */
  "AC1021", /* R2007 */
  "AC1024", /* R2010 */
  "AC1027", /* R2013 */
  "AC1032", /* R2018 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Need at least the version magic (6 bytes) plus a selector byte. */
  if (size < 8)
    return 0;

  /* Make our own mutable copy: original data is const and we rewrite the
     leading magic to steer onto the R13+ path. +1 for safety NUL. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Carve a version selector from a fuzz byte and stamp the R13+ magic.
     This leaves the rest of the payload (header-var handle fields,
     object_ref aliasing, etc.) entirely to the fuzzer. */
  unsigned sel = buf[6] % (unsigned)(sizeof (r13plus_magics) / sizeof (r13plus_magics[0]));
  memcpy (buf, r13plus_magics[sel], 6);

  /* The reference harness only enters dwg_decode when chain[0]=='A' &&
     chain[1]=='C'; our stamped magic guarantees that. */
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Even on critical error the reference harness frees — this is the
         exact free path we are interrogating. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Successful (or soft-error) decode: dwg->header.version is now R13+,
     so dwg_free dispatches to dwg_free_header_vars, then walks the global
     object_ref[] table. If any header-var handle ref aliases an object_ref
     entry, the double-free fires here through the R13+ sibling path. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}