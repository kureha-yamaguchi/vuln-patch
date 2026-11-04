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

/* Public entry point into the pre-R13 decode region, via the file loader
 * route (dwg_read_file -> dwg_decode -> decode_preR13 -> decode_preR13_entities).
 * This exercises the file-loading path (size validation, chain allocation,
 * input-format detection in dwg.c) that a direct dwg_decode() call bypasses,
 * then drives the SAME bytes into the crashing region. */
int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* The vulnerable region is only reached for the pre-R13 "AC" magic path.
     Keep the reference harness's raw bytes-to-API mapping: the file written
     is exactly (data, size), no length prefix, no re-encoding. */
  if (size < 58)
    return 0;
  /* Must look like a DWG to route through dwg_decode's PRE(R_13b1) path. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  char tmpl[] = "/tmp/llvmfuzz_r11_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

  /* Write the fuzzed bytes verbatim to the temp file. */
  {
    size_t off = 0;
    while (off < size)
      {
        ssize_t w = write (fd, data + off, size - off);
        if (w <= 0)
          {
            close (fd);
            unlink (tmpl);
            return 0;
          }
        off += (size_t)w;
      }
  }
  close (fd);

  /* Drive the file-loading public API; this reads the file back in,
     performs its own size/format checks, allocates the Bit_Chain, and
     calls dwg_decode -> decode_preR13 -> decode_preR13_entities. */
  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_read_file (tmpl, &dwg);
  (void)err;

  dwg_free (&dwg);

  unlink (tmpl);
  return 0;
}