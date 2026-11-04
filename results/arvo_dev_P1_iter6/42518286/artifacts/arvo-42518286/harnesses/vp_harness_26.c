#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/* R13+ ASCII version magics. Selecting one of these forces
   header.version >= R_13 in dwg_decode, so dwg_free takes the
   dwg_free_header_vars branch (not the preR13 branch) and then
   dwg_free_summaryinfo / dwg_free_appinfo / dwg_free_security /
   dwg_free_acds / dwg_free_filedeplist -- region functions not yet
   exercised by this harness set. Same root cause: header-var refs
   aliased in object_ref[] freed twice. */
static const char *const r13plus_magics[] = {
    "AC1012", /* R13   */
    "AC1014", /* R14   */
    "AC1015", /* R2000 */
    "AC1018", /* R2004 -> also summaryinfo/appinfo sections */
    "AC1021", /* R2007 */
    "AC1024", /* R2010 */
    "AC1027", /* R2013 */
    "AC1032", /* R2018 */
};
#define NUM_MAGIC (int)(sizeof(r13plus_magics) / sizeof(r13plus_magics[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* Build the container in the harness: force an R13+ version string
     into the leading 6 bytes so the library starts inside the R13+
     dialect, and let the fuzzer own the rest of the header/body. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Carve the dialect selector from a body byte so mutations can
     explore all R13+ variants without disturbing the magic region. */
  int sel = data[size - 1] % NUM_MAGIC;
  memcpy (buf, r13plus_magics[sel], 6);

  /* Reference-harness mapping: dat.chain = bytes, dat.size = size,
     dispatch on leading 'AC' -> dwg_decode. We've guaranteed 'AC'. */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);

  /* Whether or not decode succeeded, free the (possibly partially
     built) document. This drives dwg_free down the R13+ header-vars
     free path and the R2004+ section frees (summaryinfo/appinfo/
     security/acds/filedeplist) -- the new route for this harness.
     The reference harness calls dwg_free on error too. */
  (void)err;
  dwg_free (&dwg);

  free (buf);
  return 0;
}