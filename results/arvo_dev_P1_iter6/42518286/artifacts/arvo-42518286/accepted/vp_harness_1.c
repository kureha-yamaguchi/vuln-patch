/*****************************************************************************/
/*  LibreDWG fuzz harness — sibling-bug probe H2                             */
/*  Target: dwg_free_preR13_header_vars reached via an R2.x–R12 (AC1009 /    */
/*  AC1006 / AC1004 / AC2.10 ...) version string, decoded with dwg_decode    */
/*  then released with dwg_free. Same double-free root cause as the PoC's    */
/*  AC1010 path, but entered through a different pre-R13 dialect so that      */
/*  version-guarded header fields in header_variables_r11.spec take other    */
/*  branches.                                                                 */
/*****************************************************************************/

/* Keep this include block VERBATIM and FIRST (compat headers shadow system) */
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* A small menu of pre-R13 (< R_13) magic strings. The reference harness
 * dispatches to dwg_decode whenever the first two bytes are 'A','C', so any
 * of these keep us on the DWG-decode path, not DXF/JSON. We let the fuzzer
 * pick which dialect via a carve byte: this forces decode_preR13 /
 * dwg_free_preR13_header_vars down version-guarded branches other than the
 * AC1010 PoC. */
static const char *const preR13_magics[] = {
  "AC1009", /* R11/R12 */
  "AC1006", /* R10     */
  "AC1004", /* R9      */
  "AC1003", /* R2.60   */
  "AC1002", /* R2.50   */
  "AC2.10", /* very old */
  "AC1.50",
  "AC1010", /* keep the PoC dialect reachable too */
};
static const size_t n_magics = sizeof (preR13_magics) / sizeof (preR13_magics[0]);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least a magic + a few header bytes to be useful. */
  if (size < 8)
    return 0;

  /* Carve one control byte to choose the pre-R13 dialect, then use the
     rest of the fuzz input as the raw header/section payload. We give the
     fuzzer the whole range of dialects (no clamping to a "safe" one). */
  uint8_t sel = data[0];
  const char *magic = preR13_magics[sel % n_magics];
  size_t maglen = strlen (magic); /* always 6 for these entries */

  /* Build the container in-memory: fixed magic, then splice the remaining
     fuzz bytes directly into the body so the library starts already inside
     the chosen dialect. The fuzzer owns the section offsets / table counts /
     header-var bytes that follow the magic. */
  size_t body = size - 1;            /* bytes after the selector  */
  size_t total = maglen + body;
  if (total < 8)
    total = 8;                       /* ensure dat.size > 2 and some room */

  unsigned char *buf = (unsigned char *) malloc (total + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, total);         /* space padding, like the PoC tail */
  memcpy (buf, magic, maglen);
  if (body)
    memcpy (buf + maglen, data + 1, body);
  buf[total] = '\0';

  /* Drive the real public decode path exactly as the reference harness
     does for 'AC' inputs: dwg_decode over a Bit_Chain, then dwg_free. */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = total;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* Reference harness still calls dwg_free on partial state — do the
         same, since the double-free happens precisely on partially built
         pre-R13 documents where header vars alias object_ref[]. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Success path: this is where dwg_free_preR13_header_vars + the
     object_ref[] loop both run and can release the same handle-ref twice. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}