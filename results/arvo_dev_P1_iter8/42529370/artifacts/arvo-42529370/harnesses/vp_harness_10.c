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

/* Anchor: feed the raw bytes to dwg_decode exactly as the reference harness
 * does when chain[0]=='A' && chain[1]=='C'. This preserves the PoC mapping so
 * the recorded AC1006 preR13 crash still reproduces on the vulnerable build.
 *
 * Explore (H8): splice an R2004/R2007 magic (AC1018 / AC1021) over the first
 * 6 bytes so dwg_decode routes to decode_R2004 / decode_R2007 -> read_data_
 * section, a parallel site that trusts section->data_size vs page copy lengths
 * the same unvalidated-length-vs-buffer way. The fuzzer owns the rest of the
 * container (section/page maps, data_size fields) via mutation of the payload.
 */

static const char *const r2004_magics[] = {
  "AC1018", /* R_2004 -> decode_R2004 */
  "AC1021", /* R_2007 -> decode_R2007 */
  "AC1024", /* R_2010 -> read_r2007_init + decode_R2004 */
  "AC1027", /* R_2013 */
  "AC1032", /* R_2018 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects anything < 58 bytes */
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* ---- 1) ANCHOR: original mapping, raw bytes -> dwg_decode ---- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* drive the parsed state a little deeper, harmlessly */
        dwg_resolve_objectrefs_silent (&dwg);
      }
    dwg_free (&dwg);
  }

  /* ---- 2) EXPLORE (H8): re-tag the container as R2004/R2007 and decode ----
   * We copy the whole input into a private buffer (so we can rewrite the
   * version string without touching the fuzzer's buffer) and overwrite the
   * 6-byte magic with an R2004+ version code. Everything after byte 6 is
   * still fuzzer-controlled: the r2004/r2007 file header, section map and
   * page sizes (including section->data_size) are carved by the library from
   * these bytes, which is exactly the field read_data_section trusts. */
  {
    size_t idx = (size_t)data[6] % (sizeof (r2004_magics) / sizeof (r2004_magics[0]));
    const char *magic = r2004_magics[idx];
    unsigned char *copy = (unsigned char *)malloc (size);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    /* overwrite the 6-byte version magic; leave rest of the container intact */
    memcpy (copy, magic, 6);

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = copy;
      dat2.size = size;
      dat2.byte = 0;
      dat2.bit = 0;
      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          dwg_resolve_objectrefs_silent (&dwg2);
        }
      dwg_free (&dwg2);
    }
    free (copy);
  }

  return 0;
}