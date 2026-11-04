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

#include <string.h>
#include <stdint.h>
#include <stddef.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Same NUL-termination policy as the reference harness. */
static int
enforce_null_termination (Bit_Chain *dat, bool enforce)
{
  unsigned char *copy;
  unsigned char c;
  if (!dat->size)
    return 0;
  c = dat->chain[dat->size - 1];
  if (!enforce && c == '\0')
    return 0;
  copy = (unsigned char *)malloc (dat->size + 1);
  if (!copy)
    return 0;
  memcpy (copy, dat->chain, dat->size);
  copy[dat->size] = '\0';
  dat->chain = copy;
  return 1;
}

static Dwg_Version_Type
pick_target (unsigned char b)
{
  switch (b % 3)
    {
    case 0:
      return R_13;
    case 1:
      return R_14;
    default:
      return R_2000;
    }
}

/* Encode a parsed Dwg_Data to DWG -> dwg_encode_header_variables. */
static void
encode_dwg (Dwg_Data *dwg, Bit_Chain *src, Dwg_Version_Type target)
{
  Bit_Chain out_dat;
  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, src);
  out_dat.version = target;
  dwg_encode (dwg, &out_dat);
  if (out_dat.chain)
    free (out_dat.chain);
}

/* H8 route: build a minimal DXF HEADER section (no $HANDSEED) and splice
 * the fuzz bytes in as header-variable group/value lines, then run the
 * DXF importer and the DWG encoder (minimal-DXF branch of
 * dwg_encode_header_variables). */
static void
dxf_scaffold_route (const unsigned char *data, size_t size)
{
  static const char *vers[] = { "AC1012", "AC1014", "AC1015", "AC1018" };
  const char *ver;
  char prefix[128];
  static const char suffix[] = "\n  0\nENDSEC\n  0\nEOF\n";
  size_t plen, slen, n, i, total;
  unsigned char *buf;
  Dwg_Data dwg;
  Bit_Chain dat;
  unsigned char sel;

  if (size < 2)
    return;
  sel = data[0];
  ver = vers[sel & 3];
  n = size - 1;
  if (n > 4096)
    n = 4096;

  snprintf (prefix, sizeof (prefix),
            "  0\nSECTION\n  2\nHEADER\n  9\n$ACADVER\n  1\n%s\n", ver);
  plen = strlen (prefix);
  slen = sizeof (suffix) - 1;
  total = plen + n + slen;
  buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return;
  memcpy (buf, prefix, plen);
  for (i = 0; i < n; i++)
    {
      unsigned char c = data[1 + i];
      buf[plen + i] = c ? c : ' ';
    }
  memcpy (buf + plen + n, suffix, slen);
  buf[total] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = total;

  if (dwg_read_dxf (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      encode_dwg (&dwg, &dat, pick_target ((unsigned char)(sel >> 2)));
    }
  dwg_free (&dwg);
  free (buf);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat;
  int copied = 0;

  if (!size)
    return 0;

  /* New route first: DXF-in -> DWG encode of header variables. */
  dxf_scaffold_route (data, size);

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
    }
  else if (dat.size > 1 && dat.chain[0] == '{')
    {
      copied = enforce_null_termination (&dat, true);
      if (dwg_read_json (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          if (copied)
            bit_chain_free (&dat);
          dwg_free (&dwg);
          return 0;
        }
      dat.opts |= DWG_OPTS_INJSON;
      dwg.opts |= DWG_OPTS_INJSON;
    }
  else
    {
      copied = enforce_null_termination (&dat, false);
      if (dwg_read_dxf (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          if (copied)
            bit_chain_free (&dat);
          dwg_free (&dwg);
          return 0;
        }
    }

  /* Re-encode the parsed state to DWG: drives dwg_encode_header_variables
     over whatever header_vars the input left behind. */
  encode_dwg (&dwg, &dat, pick_target (data[size - 1]));

  if (copied)
    bit_chain_free (&dat);
  dwg_free (&dwg);
  return 0;
}