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

/* Project functions declared in decode.h / bits.h that no accepted harness
   calls yet: decode_r11_auxheader and bit_check_CRC. These live in the same
   under-fuzzed preR13 region and share the same root cause (trusting
   file-declared sizes / offsets without validating against dat->size). */
extern int decode_r11_auxheader (Bit_Chain *restrict dat,
                                 Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size < 58)
    return 0;

  /* Keep the reference harness's byte-to-API mapping EXACTLY:
     feed (data, size) verbatim to dwg_decode via an in-memory Bit_Chain,
     only for the DWG magic prefix "AC". This makes the recorded PoC
     (which begins "AC1006...") reach decode_preR13 the same way. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *)data;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* ANCHOR: this is the same call the reference harness makes for DWG input.
     On the vulnerable build the recorded PoC overflows inside
     decode_preR13_entities during this call, exactly as recorded. */
  int err = dwg_decode (&dat, &dwg);

  /* EXPLORE (reached on the FIXED build, where the anchor no longer crashes):
     drive the SAME parsed preR13 state through decode_r11_auxheader and
     bit_check_CRC — region functions in the same file, not exercised by any
     accepted harness, which trust file-declared offsets/sizes the same way
     the faulting memcpy does. */
  if (err < DWG_ERR_CRITICAL)
    {
      /* A fresh dat view over the same bytes so the auxheader decode starts
         from a fuzzer-controllable position without disturbing dwg state. */
      Bit_Chain aux = dat;
      aux.chain = (unsigned char *)data;
      aux.size = size;
      aux.bit = 0;

      /* Carve a starting byte offset for the auxheader from the tail bytes,
         giving libFuzzer the whole range (no clamp to a "safe" value):
         this tests whether decode_r11_auxheader validates its reads against
         dat->size — the same assumption the faulting path violates. */
      size_t off = 0;
      if (size >= 4)
        {
          off = (size_t)data[size - 1]
                | ((size_t)data[size - 2] << 8)
                | ((size_t)data[size - 3] << 16);
        }
      if (off < size)
        aux.byte = off;
      else
        aux.byte = 0;

      aux.from_version = dat.from_version;
      aux.version = dat.version;
      aux.opts = dat.opts;

      (void)decode_r11_auxheader (&aux, &dwg);

      /* Second new route: a CRC check over a fuzzer-chosen span. bit_check_CRC
         reads len bytes relative to start_address; feeding it a
         fuzzer-controlled start exercises another "trust the declared offset"
         site in the same region. Guard against the obvious out-of-range to
         avoid false positives from our own harness arithmetic. */
      {
        Bit_Chain crc = dat;
        crc.chain = (unsigned char *)data;
        crc.size = size;
        crc.bit = 0;
        size_t start = 0;
        if (size >= 2)
          start = ((size_t)data[0] | ((size_t)data[1] << 8)) % size;
        crc.byte = start + 2;
        if (crc.byte < size)
          (void)bit_check_CRC (&crc, start, 0xC0C1);
      }
    }

  dwg_free (&dwg);
  return 0;
}