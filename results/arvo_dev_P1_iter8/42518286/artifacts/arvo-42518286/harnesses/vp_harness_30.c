#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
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

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Header strings understood by the JSON FILEHEADER parser (dwg_version_hdr_type).
   Only well-known codes: an unknown string makes json_FILEHEADER exit(). */
static const char *const hdr_versions[] = {
  "AC1009", /* R_11  -> preR13 teardown */
  "AC1004", /* R_9 */
  "AC1006", /* R_10 */
  "AC1012", /* R_13 */
  "AC1014", /* R_14 */
  "AC1015", /* R_2000 -> dwg_free_header_vars */
  "AC1018", /* R_2004 -> summaryinfo/appinfo/security */
  "AC1021", /* R_2007 */
  "AC1024", /* R_2010 */
  "AC1027", /* R_2013 -> acds */
  "AC1032", /* R_2018 */
};
#define N_HDR_VERSIONS (sizeof (hdr_versions) / sizeof (hdr_versions[0]))

static const char *const obj_names[] = {
  "LAYER", "LTYPE", "STYLE", "BLOCK_HEADER", "VIEW", "UCS", "VPORT",
  "DIMSTYLE", "APPID", "DICTIONARY",
};
static const unsigned obj_types[] = { 51, 57, 53, 49, 61, 63, 65, 69, 67, 42 };
#define N_OBJS (sizeof (obj_names) / sizeof (obj_names[0]))

static unsigned char
byte_at (const unsigned char *data, size_t size, size_t i)
{
  return size ? data[i % size] : 0;
}

static uint32_t
u32_at (const unsigned char *data, size_t size, size_t off)
{
  return (uint32_t)byte_at (data, size, off)
         | ((uint32_t)byte_at (data, size, off + 1) << 8)
         | ((uint32_t)byte_at (data, size, off + 2) << 16)
         | ((uint32_t)byte_at (data, size, off + 3) << 24);
}

static unsigned
pick_version (const unsigned char *data, size_t size)
{
  unsigned v;
  if (size >= 6)
    for (v = 0; v < N_HDR_VERSIONS; v++)
      if (memcmp (data, hdr_versions[v], 6) == 0)
        return v;
  return byte_at (data, size, 6) % N_HDR_VERSIONS;
}

/* Route H9: JSON import -> dwg_add_Document / dwg_add_handleref / dwg_new_ref,
   whose error path may already dwg_free() the document; then add more refs
   through the public dwg_add_handleref and tear down with dwg_free. */
static void
json_route (const unsigned char *data, size_t size)
{
#ifndef DISABLE_JSON
  char json[768];
  Dwg_Data dwg;
  Bit_Chain dat;
  unsigned char *buf;
  int n, err;
  unsigned v = pick_version (data, size);
  unsigned long h1 = (unsigned long)u32_at (data, size, 7);
  unsigned long h2 = (unsigned long)u32_at (data, size, 12);
  unsigned long h3 = (unsigned long)u32_at (data, size, 17);
  unsigned o1 = byte_at (data, size, 21) % N_OBJS;
  unsigned o2 = byte_at (data, size, 22) % N_OBJS;
  unsigned c1 = byte_at (data, size, 23) % 16;
  unsigned c2 = byte_at (data, size, 24) % 16;
  unsigned shape = byte_at (data, size, 25);

  if (shape & 1)
    n = snprintf (json, sizeof (json),
                  "{\"created_by\":\"llvmfuzz\","
                  "\"FILEHEADER\":{\"version\":\"%s\"},"
                  "\"OBJECTS\":["
                  "{\"object\":\"%s\",\"index\":0,\"type\":%u,"
                  "\"handle\":[%u,%lu],\"name\":\"A%02x\"},"
                  "{\"object\":\"%s\",\"index\":1,\"type\":%u,"
                  "\"handle\":[%u,%lu],\"name\":\"B%02x\"}"
                  "]}",
                  hdr_versions[v], obj_names[o1], obj_types[o1], c1, h1,
                  byte_at (data, size, 26), obj_names[o2], obj_types[o2], c2,
                  h2, byte_at (data, size, 27));
  else
    n = snprintf (json, sizeof (json),
                  "{\"created_by\":\"llvmfuzz\","
                  "\"FILEHEADER\":{\"version\":\"%s\"},"
                  "\"OBJECTS\":["
                  "{\"object\":\"%s\",\"index\":0,\"type\":%u,"
                  "\"handle\":[%u,%lu],\"name\":\"C%02x\"}"
                  "]}",
                  hdr_versions[v], obj_names[o1], obj_types[o1], c1, h1,
                  byte_at (data, size, 26));
  if (n <= 0 || (size_t)n >= sizeof (json))
    return;

  buf = (unsigned char *)malloc ((size_t)n + 1);
  if (!buf)
    return;
  memcpy (buf, json, (size_t)n + 1);

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = (size_t)n;

  err = dwg_read_json (&dat, &dwg);
  free (buf);
  if (err >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }

  /* More global refs with fuzzer-owned absolute handles: every call goes
     through dwg_new_ref, whose failure path frees the whole Dwg_Data. */
  dwg_add_handleref (&dwg, (BITCODE_RC)(c1 + 2), h2, NULL);
  dwg_add_handleref (&dwg, (BITCODE_RC)(c2 + 2), h3, NULL);
  dwg_free (&dwg);
#else
  (void)data;
  (void)size;
#endif
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;

  if (size < 2)
    return 0;

  /* New route first: same bytes drive the JSON importer container. */
  json_route (data, size);

  /* Anchor: same bytes -> DWG decoder exactly like the reference harness. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      memset (&dwg, 0, sizeof (dwg));
      memset (&dat, 0, sizeof (dat));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_add_handleref (&dwg, (BITCODE_RC)(byte_at (data, size, 11) % 16),
                         (unsigned long)u32_at (data, size, 12), NULL);
      dwg_free (&dwg);
    }
  return 0;
}