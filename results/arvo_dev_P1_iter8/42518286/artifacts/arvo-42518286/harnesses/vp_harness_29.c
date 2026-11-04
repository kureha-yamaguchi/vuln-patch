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

/* H9: dwg_add_Document / JSON import route into dwg_free teardown.
 *
 * The JSON importer (in_json) builds a Dwg_Data via dwg_add_Document, which
 * calls dwg_add_handleref -> dwg_new_ref for handles.  On an internal
 * failure dwg_new_ref tears the whole document down with dwg_free() and
 * returns NULL -- but the helpers (dwg_free_header_vars, dwg_free_*,
 * free objects) do not NULL the freed pointers.  When the outer caller
 * then dwg_free()s again, the same strings/refs are double-freed.
 *
 * To avoid the deliberate exit() in json_FILEHEADER we emit a well-formed
 * FILEHEADER with a valid version, so the front-end validation passes and
 * execution reaches dwg_add_Document for real.  The fuzz bytes are spliced
 * into the OBJECTS / handle values so libFuzzer drives dwg_new_ref toward
 * failure while the header-vars / refs are already populated.
 */

static int initialized = 0;

/* Append an escaped, printable-only slice of the fuzz bytes to buf.
 * Keeps the JSON well-formed and the parser past FILEHEADER validation. */
static size_t append_escaped(char *buf, size_t cap, size_t pos,
                             const uint8_t *data, size_t n)
{
  for (size_t i = 0; i < n && pos + 2 < cap; i++)
    {
      uint8_t c = data[i];
      if (c == '"' || c == '\\')
        {
          if (pos + 3 >= cap) break;
          buf[pos++] = '\\';
          buf[pos++] = (char)c;
        }
      else if (c >= 0x20 && c < 0x7f)
        {
          buf[pos++] = (char)c;
        }
      else
        {
          /* map non-printables to a stable printable to stay valid JSON */
          buf[pos++] = (char)('a' + (c % 26));
        }
    }
  return pos;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (!initialized)
    {
      /* nothing persistent to set up; keep the gate cheap */
      initialized = 1;
    }

  if (size < 4)
    return 0;

  /* Carve one handle value from the first bytes; give libFuzzer the full
   * range so it can push dwg_new_ref / dwg_add_handleref to failure. */
  unsigned long handle = ((unsigned long)data[0]) |
                         ((unsigned long)data[1] << 8) |
                         ((unsigned long)data[2] << 16) |
                         ((unsigned long)data[3] << 24);

  /* select one of a few valid versions so we never hit the json_FILEHEADER
   * exit() path for an unknown version; carve which from a fuzz byte. */
  static const char *versions[] = {
    "R_11", "R_13", "R_2000", "R_2004", "R_2007", "R_2010", "R_2018"
  };
  const char *ver = versions[data[3] % (sizeof(versions)/sizeof(versions[0]))];

  const uint8_t *payload = data + 4;
  size_t psz = size - 4;
  if (psz > 4096) psz = 4096;

  /* Build a minimal but well-formed JSON document that passes FILEHEADER
   * validation and drives dwg_add_Document with a fuzzer-chosen handle. */
  size_t cap = 8192 + psz * 2;
  char *json = (char *)malloc(cap);
  if (!json)
    return 0;

  size_t pos = 0;
  pos += snprintf(json + pos, cap - pos,
                  "{\n"
                  "  \"created_by\":\"");
  /* splice some fuzz bytes into created_by (still valid JSON) */
  pos = append_escaped(json, cap, pos, payload, psz < 32 ? psz : 32);
  pos += snprintf(json + pos, cap - pos,
                  "\",\n"
                  "  \"FILEHEADER\":{\n"
                  "    \"version\":\"%s\"\n"
                  "  },\n"
                  "  \"HEADER\":{\n"
                  "    \"HANDSEED\":\"%lX\"\n"
                  "  },\n"
                  "  \"OBJECTS\":[\n"
                  "    {\n"
                  "      \"object\":\"BLOCK_CONTROL\",\n"
                  "      \"handle\":[0,%lu,0,0]\n"
                  "    },\n"
                  "    {\n"
                  "      \"object\":\"LAYER\",\n"
                  "      \"handle\":[0,%lu,0,0],\n"
                  "      \"name\":\"",
                  ver, handle, handle, handle);

  if (pos >= cap) { free(json); return 0; }
  pos = append_escaped(json, cap, pos, payload, psz);
  if (pos >= cap) { free(json); return 0; }

  pos += snprintf(json + pos, cap - pos,
                  "\"\n"
                  "    }\n"
                  "  ]\n"
                  "}\n");
  if (pos >= cap) { free(json); return 0; }
  json[pos < cap ? pos : cap - 1] = '\0';

  /* in_json wants a NUL-terminated chain; we own this buffer. */
  memset(&dwg, 0, sizeof(dwg));
  dat.chain = (unsigned char *)json;
  dat.size = pos + 1;      /* include the terminator in size */
  dat.version = R_INVALID;
  dat.from_version = R_INVALID;

  int err = dwg_read_json(&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* H9 route: the JSON import succeeded building the document.
       * Exercise the non-idempotent teardown: a correct dwg_free must be
       * safe no matter what state dwg_add_Document left behind.  The
       * double-free root cause manifests when teardown runs over state an
       * internal error-path dwg_free already partially freed. */
      dwg_free(&dwg);
    }
  else
    {
      /* Critical error: the importer may already have internally called
       * dwg_free on failure.  The reference harness still calls dwg_free
       * here -- that is exactly the H9 double-free trigger. */
      dwg_free(&dwg);
    }

  free(json);
  return 0;
}