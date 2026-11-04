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
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* H8: dwg_add_Document reached via the DXF importer (dwg_read_dxf).
 *
 * Root cause under test: an internal error-path dwg_free inside
 * dwg_add_handleref -> dwg_new_ref tears down the whole Dwg_Data and
 * returns NULL, but the pointers are not NULLed and the caller still
 * frees again -> double free. For DXF input the importer path builds
 * the document via dwg_add_Document.
 *
 * We pin a benign $ACADVER so dxf_header_read does NOT exit() on a
 * hostile version string (that is an unrelated importer bug). The
 * fuzzer owns the handle seeds / object & table section bytes that
 * actually drive dwg_add_handleref -> dwg_new_ref. */

/* Fixed DXF scaffolding: valid magic header so the header parser is
 * satisfied, then a spliced body the fuzzer controls, then footer. */
static const char dxf_prefix[] =
    "  0\n"
    "SECTION\n"
    "  2\n"
    "HEADER\n"
    "  9\n"
    "$ACADVER\n"
    "  1\n"
    "AC1009\n"
    "  0\n"
    "ENDSEC\n"
    "  0\n"
    "SECTION\n"
    "  2\n"
    "TABLES\n";

static const char dxf_suffix[] =
    "  0\n"
    "ENDSEC\n"
    "  0\n"
    "SECTION\n"
    "  2\n"
    "ENTITIES\n"
    "  0\n"
    "ENDSEC\n"
    "  0\n"
    "EOF\n";

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Keep per-input work small; cap the spliced body. */
  if (size > 4096)
    size = 4096;

  const size_t plen = sizeof (dxf_prefix) - 1;
  const size_t slen = sizeof (dxf_suffix) - 1;
  const size_t total = plen + size + slen;

  /* Build the DXF container ourselves so the importer starts inside the
   * right dialect and the fuzzer mutates the TABLES/handle bytes, not the
   * magic version string. NUL-terminated for the DXF text reader. */
  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;

  memcpy (buf, dxf_prefix, plen);
  if (size)
    memcpy (buf + plen, data, size);
  memcpy (buf + plen + size, dxf_suffix, slen);
  buf[total] = '\0';

  /* Drive the DXF importer -> dwg_add_Document / dwg_add_handleref /
   * dwg_new_ref. On the internal error path the vulnerable library frees
   * the document and returns NULL without clearing pointers. */
  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  Bit_Chain dat;
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_read_dxf (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* Critical error: the reference harness frees once here. This is the
       * external cleanup that, following an internal teardown, double-frees
       * the same header-var / object_ref pointers (H8 root cause). */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Non-critical: a real document was built. Free it once (the owner's
   * teardown through dwg_add_Document's region: dwg_free_header_vars,
   * dwg_free_object, dwg_free_summaryinfo, ...). This is the normal
   * external free that must stay well-behaved after any internal
   * error-path free the importer may have performed for individual
   * handles. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}