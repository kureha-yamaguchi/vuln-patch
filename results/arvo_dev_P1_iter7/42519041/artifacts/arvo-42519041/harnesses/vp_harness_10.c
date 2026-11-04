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
 * H3 route: obj_string_stream -> bit_read_B, reached via the R2007 / R2010+
 * section-paged object decode path (decode_R2007 / decode_R2004 -> object
 * decode -> obj_string_stream). We open that route by forcing the input into
 * an AC1021 (R2007) or AC1024/AC1027 (R2010+) dialect before handing it to the
 * real public dwg_decode(), which the reference harness calls the same way.
 *
 * The root cause is a bit-reader running one past the end of a buffer whose
 * size came from the file (obj->bitsize). We keep the reference harness's
 * byte-to-API mapping intact for the anchor (DWG magic prefix "AC" + bytes to
 * dwg_decode), and we carve the version magic + a couple of locator bytes so
 * the fuzzer can steer into the R2007/R2010 copies of the header-vars / object
 * string-stream decode rather than only the PoC's AC1015 path.
 *
 * We deliberately avoid the pre-R13 (R11) path and its teardown bugs: we never
 * emit a pre-R13 magic, and we only call dwg_decode + dwg_free on a freshly
 * zeroed Dwg_Data (never dwg_read_file / dwg_add_Document).
 */

/* R2007+ header version magics that drive the section-paged object path. */
static const char *const r2007plus_magics[] = {
  "AC1021", /* R2007  -> decode_R2007 -> read_2007_section_header */
  "AC1024", /* R2010  -> decode_R2004 -> read_2004_section_header */
  "AC1027", /* R2013  -> decode_R2004 */
  "AC1032", /* R2018  -> decode_R2004 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* dwg_decode bails out below 58 bytes; need room for a magic + payload. */
  if (size < 64)
    return 0;

  /* Carve a selector for which R2007+ dialect to force. Give the fuzzer the
     full range of the first byte; map it onto the magic table. */
  unsigned sel = data[0] % (unsigned)(sizeof (r2007plus_magics)
                                      / sizeof (r2007plus_magics[0]));
  const char *magic = r2007plus_magics[sel];

  /* Build the container in the harness: copy the fuzz bytes verbatim (same
     byte-to-API mapping as the reference harness: (buf,size) -> dwg_decode via
     a Bit_Chain), then splice the forced version magic over the first 6 bytes
     so the library starts inside the R2007/R2010 section-paged dialect. The
     remaining bytes (object map addresses, MS sizes, RL bitsizes feeding
     obj_string_stream) stay fuzzer-controlled. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* AC + 4 version digits. Keep chain[0..1]=='A','C' so the reference harness
     route (dwg_decode) is taken on the buffer. */
  memcpy (buf, magic, 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the real public decode. This runs decode_R2007 / decode_R2004 and,
     for objects with a separate string stream, obj_string_stream -> bit_read_B
     over a decompressor-sized heap buffer: the H3 sibling site. */
  int err = dwg_decode (&dat, &dwg);

  if (err < DWG_ERR_CRITICAL)
    {
      /* Non-critical: exercise a little more of the decoded state through a
         public read-only API that walks objects, giving the fuzzer another
         reachable surface after the anchored decode (not teardown-sensitive). */
      BITCODE_RL bmpsize = 0;
      (void)dwg_bmp (&dwg, &bmpsize);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}