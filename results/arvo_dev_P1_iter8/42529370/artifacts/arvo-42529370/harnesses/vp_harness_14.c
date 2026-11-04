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

/* Route into the r2007/r2004 compressed-section decoder (read_data_section)
   via a different public entry point (dwg_read_file / in-memory decode) with
   an AC1018/AC1021 magic container built in the harness.  The fuzzer owns the
   section/page data_size fields that read_data_section trusts. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* Use the first byte to pick a dialect selector so mutations can flip
     between R2004 (AC1018) and R2007 (AC1021) routing. */
  unsigned char sel = data[0] & 1;
  const char *magic = sel ? "AC1021" : "AC1018";

  /* Build a container: fixed magic (6 bytes) + the remaining fuzz bytes
     spliced in verbatim after it.  dwg_decode copies 6 magic bytes and then
     decode_R2004/decode_R2007 reads the r2004 header / section maps / page
     maps straight out of this buffer, so the fuzzer controls the
     section->data_size and page sizes that read_data_section trusts. */
  size_t payload = size - 1;
  size_t total = 6 + payload;
  if (total < 128)
    {
      /* read_data_section path needs a reasonably sized container to get
         past the early header reads; pad with zeros so the section/page
         offsets the fuzzer carves can still point into allocated space. */
      total = 1024;
    }

  unsigned char *buf = (unsigned char *)malloc (total + 1);
  if (!buf)
    return 0;
  memset (buf, 0, total + 1);
  memcpy (buf, magic, 6);
  if (payload)
    memcpy (buf + 6, data + 1, payload);
  buf[total] = '\0';

  /* Primary route: in-memory decode with the AC1018/AC1021 container,
     driving dwg_decode -> decode_R2004/decode_R2007 -> read_data_section. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;
    dat.opts = 0;

    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* exercise resolution on whatever the r2004/r2007 decoder built */
        dwg_resolve_objectrefs_silent (&dwg);
      }
    dwg_free (&dwg);
  }

  /* Secondary route: dwg_read_file, a public entry point not driven by the
     accepted set in this configuration, pushing the same container through
     the file-based decoder so the r2004/r2007 section-map reads run again. */
  {
    char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd >= 0)
      {
        ssize_t w = write (fd, buf, total);
        close (fd);
        if (w == (ssize_t)total)
          {
            Dwg_Data dwg2;
            memset (&dwg2, 0, sizeof (dwg2));
            if (dwg_read_file (tmpl, &dwg2) < DWG_ERR_CRITICAL)
              {
                dwg_resolve_objectrefs_silent (&dwg2);
              }
            dwg_free (&dwg2);
          }
        unlink (tmpl);
      }
  }

  free (buf);
  return 0;
}