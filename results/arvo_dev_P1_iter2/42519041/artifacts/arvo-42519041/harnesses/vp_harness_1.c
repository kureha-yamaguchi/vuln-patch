#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput (const unsigned char *data, size_t size);

/* Decode one buffer exactly as the reference harness does: the bytes are the
   DWG file, the Bit_Chain points straight at them, size is the exact length
   (so any read past the end lands in a redzone). */
static void
decode_buffer (unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat;

  memset (&dwg, 0, sizeof (dwg));
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = len;
  (void)dwg_decode (&dat, &dwg);
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const unsigned char *data, size_t size)
{
  /* Same detection as the reference harness: only DWG ("AC....") inputs
     go down the dwg_decode -> decode_R13_R2000 -> header_variables path. */
  if (size <= 2 || data[0] != 'A' || data[1] != 'C')
    return 0;

  /* Pass 1: the anchor. Exactly the reference mapping, no copy. */
  decode_buffer ((unsigned char *)data, size);

  /* Pass 2: same file but truncated into a fresh, exactly-sized heap
     buffer. The header-variables section is parsed bitwise with
     bit_read_B/BS/BL/... which assume the section lies inside the chain;
     cutting the tail moves the end of the buffer into or right after that
     section, probing other fields of header_variables.spec that may read
     past the end the same way. */
  {
    size_t cut = (size_t)(data[size - 1] % 97) + 1;
    if (size > cut && size - cut >= 58)
      {
        size_t len = size - cut;
        unsigned char *copy = (unsigned char *)malloc (len);
        if (copy)
          {
            memcpy (copy, data, len);
            decode_buffer (copy, len);
            free (copy);
          }
      }
  }

  /* Pass 3: cut at a position derived from the middle of the input, so the
     fuzzer can steer the end-of-buffer to arbitrary offsets in the header
     vars / classes / handles sections independently of the tail byte. */
  if (size > 64)
    {
      size_t pos = ((size_t)data[size / 2] << 8 | data[size / 2 + 1]) % size;
      if (pos >= 58 && pos < size)
        {
          unsigned char *copy = (unsigned char *)malloc (pos);
          if (copy)
            {
              memcpy (copy, data, pos);
              decode_buffer (copy, pos);
              free (copy);
            }
        }
    }

  return 0;
}