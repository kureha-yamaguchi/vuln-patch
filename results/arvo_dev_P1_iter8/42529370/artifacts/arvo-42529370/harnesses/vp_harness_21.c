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

/* H8: read_data_section (src/decode_r2007.c) — reached via decode_R2004 /
 * decode_R2007 from dwg_decode when the magic selects the AC1018+ dialect.
 *
 * New route: no accepted harness has driven dwg_decode into the R2004/R2007
 * compressed-section machinery (decode_R2004, decode_R2007, read_file_header,
 * read_sections_map, read_pages_map, read_data_section). The root-cause twin
 * is the same trusted-length-vs-buffer assumption: read_data_section allocates
 * decomp = calloc(section->data_size,1) and copies pages into it trusting
 * sizes read from the file against the actual input buffer.
 *
 * We build our own AC1018/AC1021 container in-memory and splice the fuzz bytes
 * into the r2004 file-header region (the fields that become section/page
 * offsets, counts and data_size), then pass the whole buffer to dwg_decode the
 * same way the reference harness does (Bit_Chain{chain,size}).  The fuzzer owns
 * the controlling fields; we do not clamp them.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough bytes to form a plausible r2004 header region. */
  if (size < 128)
    return 0;

  /* Pick the dialect from one fuzz byte so mutations can flip between the two
     parallel implementations decode_R2004 / decode_R2007, both of which reach
     read_data_section via read_sections_map/read_pages_map. */
  const char *magic;
  switch (data[0] & 1)
    {
    case 0:
      magic = "AC1018"; /* R2004 -> decode_R2004 */
      break;
    default:
      magic = "AC1021"; /* R2007 -> decode_R2007 */
      break;
    }

  /* Build a container at least as large as the input, padded so the r2004
     file-header offsets (byte 0x80 region) exist.  The library seeks into this
     buffer using file-supplied offsets; the overread/overalloc twin happens
     when section->data_size and page sizes exceed the buffer.  We give the
     fuzzer direct control of those fields by copying its bytes verbatim after
     the fixed 6-byte magic. */
  size_t buflen = size + 0x400;
  unsigned char *buf = (unsigned char *)malloc (buflen);
  if (!buf)
    return 0;
  memset (buf, 0, buflen);

  /* Fixed magic + version that make dwg_version_hdr_type select R2004/R2007
     and dwg_decode dispatch to decode_R2004 / decode_R2007. */
  memcpy (buf, magic, 6);

  /* Splice the fuzz payload verbatim right after the magic.  This lands the
     fuzzer's bytes directly into the file-header, r2004_header, section-map
     and page-map fields (version string tail, maint ver, preview addr,
     codepage, security flags, and the encrypted r2004 header carrying
     section counts / data sizes).  No length prefix, no re-encoding. */
  memcpy (buf + 6, data, size);

  /* Ensure the classic "AC" sniff at [0],[1] still holds (it does from the
     magic) and that the smallest-size gate in dwg_decode (size >= 58) passes.
     buflen >= size + 0x400 guarantees that. */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the R2004/R2007 route.  On a correct build this returns an error for
     malformed section maps; on the vulnerable twin the trusted data_size /
     page-size drives read_data_section's calloc + per-page copy past the
     buffer.  We deliberately do NOT touch the preR13 entities path (different
     magic) nor the R13-R2000 header-variable path (different magic), so any
     crash here comes from the r2007 compressed-section region, not the
     already-known bit_read_B/bit_read_BB header-var bugs. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}