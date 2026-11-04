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

/*
 * H8 route: drive the R2004/R2007 compressed-section path (decode_R2004 /
 * decode_R2007 -> read_data_section), which trusts section->data_size against
 * the page copy lengths, the same unvalidated-length-vs-buffer assumption as
 * the preR13 entities crash, but on a completely different dialect.
 *
 * Strategy:
 *  - The fuzzer's first input is the recorded preR13 PoC (magic "AC1006...").
 *    We keep the reference harness's byte-to-API mapping EXACTLY for that case:
 *    pass (data,size) straight into dwg_decode via an in-memory Bit_Chain.
 *    This preserves the anchor so the PoC still reaches the region.
 *  - When the fuzzer mutates the magic toward "AC1018" (R2004) or "AC1021"
 *    (R2007), dwg_decode routes into decode_R2004 / decode_R2007 and then
 *    read_data_section — region functions NOT walked by any accepted harness.
 *
 * To actively STEER the fuzzer into the R2004/R2007 branch (instead of waiting
 * for it to discover AC1018/AC1021 by chance), we additionally build a second
 * container in a fresh buffer: we copy the fuzz payload but FORCE the 6-byte
 * magic to an R2004/R2007 version string selected from a fuzz byte, splicing
 * the fuzzer's own bytes into the version-code field. This makes dwg_decode
 * take decode_R2004 / decode_R2007 -> read_data_section with fuzzer-owned
 * section/page sizes, opening the new route while the original anchor is still
 * exercised first.
 *
 * We call dwg_decode (shared) but the crash stack / region functions reached
 * (decode_R2004, decode_R2007, read_r2007_init, read_data_section ...) are new.
 */

static int g_init = 0;

static void
run_decode (const unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len < 58 || !buf)
    return;
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* resolve pass over whatever objects the R2004/R2007 path built */
      dwg_resolve_objectrefs_silent (&dwg);
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (!g_init)
    {
      g_init = 1;
    }

  if (size < 58)
    return 0;

  /* --- Anchor: feed the PoC bytes to dwg_decode exactly as the reference
     harness does (same construction, no prefix, no re-encode). On the recorded
     PoC (AC1006...) this reaches the preR13 region as before. --- */
  run_decode ((const unsigned char *)data, size);

  /* --- New route (H8): force the R2004 / R2007 dialect so dwg_decode routes
     into decode_R2004 / decode_R2007 -> read_data_section, a path no accepted
     harness walks. We copy the fuzz payload and overwrite only the 6-byte
     magic, selecting the version from a fuzz byte so the fuzzer controls which
     compressed-section decoder runs; the rest of the body (section/page maps,
     data_size, page sizes) stays fuzzer-owned. --- */
  {
    unsigned char *mut = (unsigned char *)malloc (size);
    if (!mut)
      return 0;
    memcpy (mut, data, size);

    /* pick version string from a fuzz byte */
    switch (data[size - 1] & 3)
      {
      case 0:
        memcpy (mut, "AC1018", 6); /* R2004 -> decode_R2004 */
        break;
      case 1:
        memcpy (mut, "AC1021", 6); /* R2007 -> decode_R2007 */
        break;
      case 2:
        memcpy (mut, "AC1024", 6); /* R2010 -> read_r2007_init + decode_R2004 */
        break;
      default:
        memcpy (mut, "AC1027", 6); /* R2013 -> decode_R2004 */
        break;
      }

    run_decode (mut, size);
    free (mut);
  }

  return 0;
}