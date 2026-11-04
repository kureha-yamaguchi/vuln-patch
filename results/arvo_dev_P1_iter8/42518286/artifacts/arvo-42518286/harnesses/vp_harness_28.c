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

/* A small set of versions to let the fuzzer steer which dwg_free_* teardown
   helper runs (preR13 vs R13-R2000 vs R2004+ vs R2013+), since the root cause
   is that none of them NULL their freed pointers and dwg_free is not idempotent. */
static const char *const versions[] = {
  "R_11", "R_12", "R_13", "R_14", "R_2000",
  "R_2004", "R_2007", "R_2010", "R_2013", "R_2018"
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* If the raw input already looks like JSON, feed it straight through so the
     fuzzer can mutate into the full importer directly. Otherwise, wrap the
     fuzz bytes into a JSON scaffold whose version and handle fields are owned
     by the fuzzer. */
  if (size < 2)
    return 0;

  unsigned char *json = NULL;
  size_t json_len = 0;

  if (data[0] == '{')
    {
      /* Anchor path: input is raw JSON. Copy + NUL terminate. */
      json = (unsigned char *)malloc (size + 1);
      if (!json)
        return 0;
      memcpy (json, data, size);
      json[size] = '\0';
      json_len = size;
    }
  else
    {
      /* Explore path: carve controlling fields from the fuzz bytes and build
         a JSON document around them. */
      size_t off = 0;
      uint8_t vsel = data[off++] % (uint8_t)(sizeof (versions) / sizeof (versions[0]));
      const char *ver = versions[vsel];

      /* Carve several raw handle values the fuzzer owns; these drive
         dwg_add_handleref / dwg_new_ref inside dwg_add_Document. Give the
         fuzzer the full 32-bit range (no clamping to "safe" values). */
      uint32_t h0 = 0, h1 = 0, h2 = 0;
      if (off + 4 <= size) { memcpy (&h0, data + off, 4); off += 4; }
      if (off + 4 <= size) { memcpy (&h1, data + off, 4); off += 4; }
      if (off + 4 <= size) { memcpy (&h2, data + off, 4); off += 4; }

      /* Remaining bytes become an arbitrary string payload spliced into a
         header string field, so string TVs get populated before any failing
         handleref (the pointers that would be double-freed). */
      size_t paylen = (off <= size) ? (size - off) : 0;
      if (paylen > 256)
        paylen = 256;

      /* Build the string payload, escaping control / quote / backslash bytes
         so the JSON stays parseable (we want the importer to populate the
         document, not bail at the lexer). */
      char strbuf[256 * 6 + 1];
      size_t sp = 0;
      for (size_t i = 0; i < paylen; i++)
        {
          unsigned char c = data[off + i];
          if (c == '"' || c == '\\')
            {
              strbuf[sp++] = '\\';
              strbuf[sp++] = (char)c;
            }
          else if (c >= 0x20 && c < 0x7f)
            {
              strbuf[sp++] = (char)c;
            }
          else
            {
              /* \u00XX escape */
              static const char hx[] = "0123456789abcdef";
              strbuf[sp++] = '\\';
              strbuf[sp++] = 'u';
              strbuf[sp++] = '0';
              strbuf[sp++] = '0';
              strbuf[sp++] = hx[(c >> 4) & 0xf];
              strbuf[sp++] = hx[c & 0xf];
            }
        }
      strbuf[sp] = '\0';

      /* Assemble the JSON scaffold. The FILEHEADER.version selects the dialect;
         the OBJECTS array references fuzzer-owned handle values to drive the
         handleref machinery; HEADER carries a fuzzer-controlled string. */
      size_t cap = sp + 1024;
      json = (unsigned char *)malloc (cap);
      if (!json)
        return 0;
      int n = snprintf (
          (char *)json, cap,
          "{\"created_by\":\"fuzz\","
          "\"FILEHEADER\":{\"version\":\"%s\"},"
          "\"HEADER\":{\"MENU\":\"%s\",\"HANDSEED\":\"%X\"},"
          "\"OBJECTS\":["
          "{\"object\":\"BLOCK_CONTROL\",\"handle\":[0,%u],"
          "\"entries\":[[\"H\",%u,0]]},"
          "{\"object\":\"LAYER\",\"handle\":[0,%u],"
          "\"name\":\"%s\"}"
          "]}",
          ver, strbuf, (unsigned)h0, (unsigned)h1, (unsigned)h2,
          (unsigned)h2, strbuf);
      if (n < 0)
        {
          free (json);
          return 0;
        }
      json_len = (size_t)n < cap ? (size_t)n : cap - 1;
    }

  /* Drive the importer. Bit_Chain mirrors the reference harness setup. */
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));

  dat.chain = json;
  dat.size = json_len;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_read_json (&dat, &dwg);

  if (err >= DWG_ERR_CRITICAL)
    {
      /* On a critical error the importer's dwg_add_Document path may already
         have torn down (internal dwg_free). The reference harness then calls
         dwg_free again -- this is the anchored double-free site. */
      dwg_free (&dwg);
      free (json);
      return 0;
    }

  /* NEW ROUTE: the document imported cleanly. Instead of immediately freeing,
     re-serialize it through dwg_write_json -- a public entry point no accepted
     harness in this set exercises. This walks the same populated object/header
     string state the free helpers would later free, giving coverage of the
     imported document through an independent path before teardown. */
  dwg.opts |= DWG_OPTS_INJSON;
  dat.opts |= DWG_OPTS_INJSON;

  Bit_Chain out = { NULL, 0, 0, 0, 0 };
  memset (&out, 0, sizeof (out));
  bit_chain_set_version (&out, &dat);

  /* dwg_write_json wants a writable chain backing; give it a small buffer
     start that it will grow itself. */
  (void)dwg_write_json (&out, &dwg);

  /* Free the output chain the writer owns. */
  if (out.chain)
    bit_chain_free (&out);

  /* Finally free the document. If any free helper left a dangling pointer
     during the import (the root cause), a subsequent full free -- or the
     interaction with the just-completed write -- exposes it here. */
  dwg_free (&dwg);

  free (json);
  return 0;
}