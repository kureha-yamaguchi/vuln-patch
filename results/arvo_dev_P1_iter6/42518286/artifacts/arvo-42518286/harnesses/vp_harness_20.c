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
#include "out_dxf.h"

/* H2: dwg_free_preR13_header_vars reached via an AC1009 / R2.x-R9 version
 * string instead of the PoC's AC1010.  A different pre-R13 version takes
 * different version-guarded branches in header_variables_r11.spec, so other
 * handle fields there may still be freed while also aliased in object_ref[].
 *
 * Route: build an AC1009 (or other pre-R13) container in the harness, decode
 * it with dwg_decode, then drive the decoded pre-R13 state through dwg_out_dxf
 * (a project function no accepted harness calls) before the final dwg_free.
 */

/* Pre-R13 version magics the library recognises.  We pick one by a fuzz byte,
 * forcing header.version < R_13 and the preR13 header-vars free path, but with
 * a version string other than the PoC's AC1010. */
static const char *const prer13_magics[] = {
    "AC1009", /* R11/R12 */
    "AC1006", /* R10     */
    "AC1004", /* R9      */
    "AC1002", /* R2.6    */
    "AC1003", /* R2.5    */
    "AC1001", /* R2.22   */
    "AC2.10", /* R2.10   */
    "MC0.0",  /* R1.1    */
};
#define NUM_MAGICS ((int)(sizeof (prer13_magics) / sizeof (prer13_magics[0])))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  Bit_Chain out = { NULL, 0, 0, 0, 0 };

  if (size < 8)
    return 0;

  /* Carve the version selector from the first fuzz byte; give the fuzzer the
   * whole set of pre-R13 dialects so it can explore the version-guarded
   * branches in the r11 spec. */
  int sel = data[0] % NUM_MAGICS;
  const char *magic = prer13_magics[sel];
  size_t maglen = strlen (magic);

  /* Build the container: fixed pre-R13 magic, then the remaining fuzz bytes
   * spliced in as the pre-R13 fixed header (entity start/end, block/extra
   * section offsets, table descriptors, header var bytes).  The fuzzer owns
   * every field after the magic. */
  size_t payload = size - 1; /* bytes after the version selector */
  size_t total = maglen + payload;
  if (total < 16)
    total = 16; /* ensure dat.size > 2 and some header room */

  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, total); /* pad with spaces, matching the PoC shape */
  memcpy (buf, magic, maglen);
  if (payload)
    memcpy (buf + maglen, data + 1, payload);
  buf[total] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Still free the partially built dwg: this is the H2 free-site on an
       * AC1009/R2.x header that failed mid-decode. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: drive the decoded pre-R13 state through the DXF writer, a
   * project function no accepted harness in this set calls.  This walks the
   * same header-var / object_ref aliased refs through an output path before
   * the free, giving the fuzzer a fresh region to explore on the fixed build. */
  memset (&out, 0, sizeof (out));
  bit_chain_set_version (&out, &dat);
  (void)dwg_out_dxf (&dwg, &out);
  if (out.chain)
    bit_chain_free (&out);

  /* Final free: this takes dwg_free_preR13_header_vars for the non-AC1010
   * pre-R13 version, exercising the H2 alias/double-free assumption. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}