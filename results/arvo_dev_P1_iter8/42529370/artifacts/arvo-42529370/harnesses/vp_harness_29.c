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

/* Route H8: build an R2007 (AC1021) container so dwg_decode dispatches to
   decode_R2007 -> read_r2007_meta_data -> read_data_section, a different
   parser subsystem than the preR13 entities path. The fuzzer owns the
   r2007 file-header fields (page/section map sizes, data_size, counts)
   which read_data_section trusts against the real buffer size. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;

  /* Need enough to carry a plausible R2007 file header region. */
  if (size < 0x120)
    return 0;

  /* Minimum container size: R2007 reads a fixed-size encrypted file header
     starting around 0x80. Give it room and splice fuzz bytes into the
     header fields. */
  buflen = size;
  if (buflen < 0x400)
    buflen = 0x400;

  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memset (buf, 0, buflen + 1);
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the R2007 dialect: AC1021 magic. The reference harness requires
     chain[0]=='A' && chain[1]=='C'; dwg_version_hdr_type("AC1021") selects
     R_2007 so dwg_decode takes the decode_R2007 branch. */
  memcpy (buf, "AC1021", 6);
  /* bytes 6..0x0b: often version flags; leave whatever fuzz carved, but the
     12th byte region holds codepage/app markers. Keep fuzz-controlled. */

  /* The r2007 file header is located at offset 0x80 and is 0x100 bytes of
     encrypted/obfuscated data that read_file_header() decodes into counts
     and the section/page map offsets+sizes. Those map sizes and the per
     section data_size are exactly the fuzzer-owned fields that
     read_data_section trusts. We deliberately do NOT clamp them: splice
     the remaining fuzz bytes across the 0x80..0x180 header window so the
     fuzzer drives data_size / page sizes to arbitrary values. */
  {
    size_t hdr_off = 0x80;
    size_t hdr_len = 0x100;
    size_t avail = (size > hdr_off) ? (size - hdr_off) : 0;
    size_t i;
    /* Mix fuzz bytes into the header window from a secondary cursor so even
       small inputs populate section map sizes. Use the tail of data. */
    for (i = 0; i < hdr_len && (hdr_off + i) < buflen; i++)
      {
        unsigned char v;
        if (avail && i < avail)
          v = data[hdr_off + i];
        else
          /* derive from the input prefix so it stays fuzzer-controlled */
          v = data[(i * 7 + 3) % size];
        buf[hdr_off + i] = v;
      }
  }

  /* Drive the input through the R2007 route. Do NOT go anywhere near the
     preR13 (AC1006) entities path or the R13..R2000 header-variable path;
     the AC1021 magic guarantees dwg_decode -> decode_R2007. */
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}