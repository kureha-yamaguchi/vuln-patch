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

/* Header layout for pre-R13 (R_2_0b+) is read starting at dat->byte = 0x06
   via header.spec. The extras_start / extras_size fields live in the DWG
   header block. We cannot see the exact spec offsets here, so we drive the
   values by splicing fuzz-controlled bytes into the header region of a copy,
   letting the fuzzer discover which offsets map onto extras_start/size while
   keeping the PoC's own bytes flowing unchanged to dwg_decode. */

static int
run_decode (const uint8_t *buf, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (size <= 2 || buf[0] != 'A' || buf[1] != 'C')
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same mapping as the reference harness: pass the raw bytes to dwg_decode. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }
  dwg_free (&dwg);
  return 0;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* 1) ANCHOR: feed the input exactly as the reference harness does.
     This re-finds the PoC's own site (ENTITIES_SECTION_INDEX) and keeps the
     recorded seed valid. */
  run_decode (data, size);

  /* 2) EXPLORE H2: EXTRAS_SECTION_INDEX path.
     decode_preR13 reads extras_start / extras_size from the pre-R13 header
     (parsed from dat->byte = 0x06 onward via header.spec), masks size only to
     0xffffff, then reaches the same unvalidated entity-copy loop. We build a
     mutated copy of the input and splice fuzz-controlled bytes into the
     header region so the fuzzer can drive an oversized extras section without
     losing the AC magic / version dialect that selects the pre-R13 path. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C' && size >= 24)
    {
      unsigned char *copy = (unsigned char *)malloc (size);
      if (copy)
        {
          memcpy (copy, data, size);

          /* The pre-R13 header is read from offset 0x06. The extras_start and
             extras_size RL fields live within the header block parsed by
             header.spec. We overwrite a span of the header region (bytes
             0x06..0x14+) with fuzz-derived values so the fuzzer can place a
             large extras_size (masked only to 0xffffff, far exceeding the
             true buffer length) there. We leave the magic (0..5) untouched so
             dwg_version_hdr_type still selects a pre-R13 version and
             decode_preR13 still runs. */

          /* Carve two 32-bit controlling fields from the tail of the input. */
          uint32_t v_start = 0, v_size = 0;
          if (size >= 8)
            {
              v_start = (uint32_t)data[size - 1]
                        | ((uint32_t)data[size - 2] << 8)
                        | ((uint32_t)data[size - 3] << 16)
                        | ((uint32_t)data[size - 4] << 24);
              v_size = (uint32_t)data[size - 5]
                       | ((uint32_t)data[size - 6] << 8)
                       | ((uint32_t)data[size - 7] << 16)
                       | ((uint32_t)data[size - 8] << 24);
            }

          /* Spray these values across the header block so that whichever
             offset header.spec maps to extras_start / extras_size picks up a
             fuzz-controlled (potentially oversized) value. Keep it inside the
             header area and never touch the 6-byte magic. */
          {
            size_t off;
            for (off = 0x06; off + 8 <= size && off < 0x40; off += 8)
              {
                copy[off + 0] = (unsigned char)(v_start & 0xff);
                copy[off + 1] = (unsigned char)((v_start >> 8) & 0xff);
                copy[off + 2] = (unsigned char)((v_start >> 16) & 0xff);
                copy[off + 3] = (unsigned char)((v_start >> 24) & 0xff);
                copy[off + 4] = (unsigned char)(v_size & 0xff);
                copy[off + 5] = (unsigned char)((v_size >> 8) & 0xff);
                copy[off + 6] = (unsigned char)((v_size >> 16) & 0xff);
                copy[off + 7] = (unsigned char)((v_size >> 24) & 0xff);
                /* alternate the pairing so both field orderings get coverage */
                {
                  uint32_t t = v_start;
                  v_start = v_size;
                  v_size = t;
                }
              }
          }

          run_decode (copy, size);
          free (copy);
        }
    }

  return 0;
}