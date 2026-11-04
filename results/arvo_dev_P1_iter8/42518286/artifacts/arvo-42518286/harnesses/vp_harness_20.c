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
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

/* H8: drive dwg_add_Document / dwg_add_handleref / dwg_new_ref via the DXF
 * importer (dwg_read_dxf), then tear the document down with dwg_free.
 *
 * Anchor: the recorded PoC starts with "AC1010" -> keep the reference
 * harness's exact byte-to-API mapping (dwg_decode over (data,size)) so the
 * seed still reaches the preR13 decode / dwg_free teardown region.
 *
 * Explore: for non-DWG input, build a DXF container with a FIXED, known-good
 * $ACADVER (AC1009) so we do NOT drive dxf_header_read into its hostile
 * exit() path, and splice the fuzz bytes into the TABLES/entity area where the
 * importer builds handle refs via dwg_add_handleref. Then dwg_free().
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;

  if (size < 2)
    return 0;

  /* ---- Anchor route: preserve reference mapping for the recorded PoC ---- */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      dat.chain = (unsigned char *)data;
      dat.size = size;
      memset (&dwg, 0, sizeof (dwg));
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
      return 0;
    }

#ifndef DISABLE_DXF
  /* Avoid the JSON path and anything the reference treats specially. */
  if (data[0] == '{')
    return 0;

  /* ---- Explore route: DXF importer -> dwg_add_Document region ---- */

  /* Build a DXF document with a fixed, safe header version so the header
   * parser does not call exit() on a hostile $ACADVER. The fuzzer owns the
   * TABLES/ENTITIES payload, where handle seeds and table entries are built
   * into refs via dwg_add_handleref / dwg_new_ref. */
  static const char prefix[] =
      "  0\r\n"
      "SECTION\r\n"
      "  2\r\n"
      "HEADER\r\n"
      "  9\r\n"
      "$ACADVER\r\n"
      "  1\r\n"
      "AC1009\r\n"
      "  0\r\n"
      "ENDSEC\r\n"
      "  0\r\n"
      "SECTION\r\n"
      "  2\r\n"
      "TABLES\r\n";

  static const char suffix[] =
      "  0\r\n"
      "ENDSEC\r\n"
      "  0\r\n"
      "SECTION\r\n"
      "  2\r\n"
      "ENTITIES\r\n"
      "  0\r\n"
      "ENDSEC\r\n"
      "  0\r\n"
      "EOF\r\n";

  const size_t plen = sizeof (prefix) - 1;
  const size_t slen = sizeof (suffix) - 1;
  /* cap fuzz payload so per-input work stays small/fast */
  size_t payload = size;
  if (payload > 4096)
    payload = 4096;

  size_t total = plen + payload + slen;
  char *buf = (char *)malloc (total + 1);
  if (!buf)
    return 0;

  memcpy (buf, prefix, plen);
  /* splice the fuzz bytes verbatim into the TABLES section body */
  memcpy (buf + plen, data, payload);
  memcpy (buf + plen + payload, suffix, slen);
  buf[total] = '\0';

  {
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = (unsigned char *)buf;
    dat.size = total;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }
    /* Teardown through the region (dwg_free -> dwg_free_header_vars /
     * dwg_free_object / free_preR13_object / dwg_free_* helpers). */
    dwg_free (&dwg);
  }

  free (buf);
#endif /* DISABLE_DXF */

  return 0;
}