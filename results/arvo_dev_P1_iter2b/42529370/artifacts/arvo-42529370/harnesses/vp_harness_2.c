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

/* Route-in: dwg_read_file -> dwg_decode -> decode_preR13 ->
   decode_preR13_entities -> memcpy. No accepted harness uses the
   file-based public entry point, so the file-read allocation/size path
   is exercised here before the anchored crash site. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails on < 58 bytes; the pre-R13 path needs >= 0x1f0.
     Keep a modest floor so we actually reach the entities decoder. */
  if (size < 58)
    return 0;

  /* Only pursue the DWG magic path; mirror the reference harness's
     bytes-to-API mapping (raw bytes, no re-encoding). */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Write the fuzzed bytes verbatim to a temp file, then decode via the
     public file API. This drives dwg_read_file's own buffer setup. */
  char tmpl[] = "/tmp/llvmfuzz_r11_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    return 0;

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

  {
    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Public route into the crash region: dwg_read_file maps the file
       and calls dwg_decode, which dispatches to decode_preR13 for the
       AC1006 (pre-R13) magic and then into decode_preR13_entities. */
    int err = dwg_read_file (tmpl, &dwg);
    (void)err;

    dwg_free (&dwg);
  }

  unlink (tmpl);
  return 0;
}