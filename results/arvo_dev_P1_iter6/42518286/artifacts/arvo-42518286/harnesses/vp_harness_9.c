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
#include "in_dxf.h"

/*
 * H6: dxf_read_file / dwg_free (via in_dxf).
 *
 * Root cause under test: pre-R13 header-variable free assumes it owns the
 * handle-ref objects stored in dwg->header_vars, but those refs are also
 * registered in dwg->object_ref[] (via dwg_add_handleref/dwg_new_ref), so
 * dwg_free releases the same pointer twice.
 *
 * The DXF importer (dwg_read_dxf) also builds header refs with
 * dwg_add_handleref/dwg_new_ref. When $ACADVER is AC1009 or older,
 * header.version < R_13, so dwg_free takes the preR13 header-vars free on
 * refs that are also in object_ref[] -- the same alias/free mismatch, reached
 * through a different entry point (the non-'AC' / DXF branch) that no accepted
 * harness drives.
 *
 * Route divergence vs. accepted harnesses:
 *   - enters dwg_free via the DXF import path (dwg_read_dxf) instead of
 *     dwg_decode;
 *   - the version is carved so the fuzzer can reach pre-R13 header-var frees
 *     from an ASCII DXF container.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Build an ASCII DXF container in-harness:
   *   HEADER section selecting a pre-R13 $ACADVER (AC1009 => R_12 < R_13),
   *   followed by the fuzz bytes (header vars, tables, entities, etc.),
   *   closed with ENDSEC / EOF so the parser can walk the whole thing.
   *
   * The fuzzer owns everything after the fixed version prefix: variable
   * names, values, table records, additional sections. That is where the
   * header handle-vars (CLAYER, CELTYPE, TEXTSTYLE, ...) get built, which is
   * exactly what populates header_vars and object_ref[] with aliased refs.
   */
  static const char dxf_prefix[] =
      "  0\r\n"
      "SECTION\r\n"
      "  2\r\n"
      "HEADER\r\n"
      "  9\r\n"
      "$ACADVER\r\n"
      "  1\r\n"
      "AC1009\r\n";
  /* Trailer to give the importer a clean place to stop if the fuzz body does
   * not close the structure itself. */
  static const char dxf_suffix[] =
      "\r\n"
      "  0\r\n"
      "ENDSEC\r\n"
      "  0\r\n"
      "EOF\r\n";

  const size_t prelen = sizeof (dxf_prefix) - 1;
  const size_t suflen = sizeof (dxf_suffix) - 1;

  /* Cap body size to keep per-input work small/fast. */
  size_t body = size;
  if (body > (1u << 16))
    body = 1u << 16;

  size_t total = prelen + body + suflen;
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;

  memcpy (buf, dxf_prefix, prelen);
  if (body)
    memcpy (buf + prelen, data, body);
  memcpy (buf + prelen + body, dxf_suffix, suflen);
  buf[total] = '\0'; /* NUL-terminate: DXF parser relies on string termination */

  Dwg_Data dwg;
  Bit_Chain dat;
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));

  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the DXF import path -- the sibling entry point into dwg_free that
   * no accepted harness exercises. */
  int err = dwg_read_dxf (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* Reference harness still frees the partially built dwg on error. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Successful (or non-critical) import: this is where the pre-R13
   * header-vars free runs over refs that are also aliased in object_ref[]. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}