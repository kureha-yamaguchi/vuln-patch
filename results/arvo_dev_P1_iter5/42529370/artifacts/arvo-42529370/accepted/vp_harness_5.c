#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* R_11 pre-R13 route into decode_preR13_entities via dwg_read_file.
   H5: entities_start < 16 so that `real_start -= 16` underflows on the
   SINCE(R_11) branch, driving the UNKNOWN_UNTIL / oversized-copy logic. */

/* Minimum buffer size: decode_preR13 rejects dat->size < 0x1f0. */
#define MIN_DWG 0x300

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough bytes to build a plausible R_11 container. */
  if (size < 32)
    return 0;

  size_t buflen = size;
  if (buflen < MIN_DWG)
    buflen = MIN_DWG;
  if (buflen > (1u << 20))
    buflen = (1u << 20);

  unsigned char *buf = (unsigned char *)malloc (buflen);
  if (!buf)
    return 0;

  /* Start from the fuzzer's bytes, zero-padded out to buflen so that
     mutations reach the header-variable / size / offset fields. */
  memset (buf, 0, buflen);
  memcpy (buf, data, size <= buflen ? size : buflen);

  /* Pin the magic to an R_11 dialect so dwg_decode takes the
     PRE(R_13b1) -> decode_preR13 -> SINCE(R_11) path, where the
     `real_start -= 16` underflow lives. "AC1.50" => R_11. */
  const char magic[6] = { 'A', 'C', '1', '.', '5', '0' };
  memcpy (buf, magic, 6);

  /* Exercise a not-yet-covered region helper: version-name lookup on the
     version this magic selects. Pure, no ownership issues. */
  {
    Dwg_Version_Type v = dwg_version_hdr_type ("AC1.50");
    const char *vn = dwg_version_type (v);
    (void)vn;
  }

  /* Carve the entities_start-controlling area so the fuzzer can steer
     the computed start below 16 (triggering the SINCE(R_11) underflow)
     while leaving the length fields wide open. We do NOT clamp these to
     "safe" values -- give the whole range to the fuzzer. The header is
     read from dat->byte 0x06 onward (see decode_preR13), so the bytes
     around 0x06..0x14 and the header-variable region near 0x5e carry the
     start/size semantics. We leave them fuzzer-owned via the copy above;
     only ensure a couple of structural bytes exist. */
  if (buflen > 0x06)
    {
      /* keep offset 0x05 as part of magic terminator region untouched */
    }

  /* dwg_read_file is a public entry point not reached by the existing
     crash set's routes; use it (via a temp file) to open a new route
     into dwg_decode -> decode_preR13 -> decode_preR13_entities. */
  char tmpl[] = "/tmp/llvmfuzz_h5_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t off = 0;
    while (off < buflen)
      {
        ssize_t w = write (fd, buf + off, buflen - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);

  {
    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));
    int err = dwg_read_file (tmpl, &dwg);
    (void)err;
    dwg_free (&dwg);
  }

  unlink (tmpl);
  free (buf);
  return 0;
}