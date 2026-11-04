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

/* H8: reach decode_R2007 -> read_system_page via the AC1021 dialect.
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference harness
 * does, so the recorded preR13 (AC1006) PoC still reproduces the known
 * crash.  Explore: build a second in-memory container carrying the AC1021
 * magic with fuzzer-controlled system-page size fields, and decode that too,
 * so on the fixed build the fuzzer explores the r2007 system-page route. */

static void
run_decode (const unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len < 3)
    return;
  /* Only the DWG path of the reference harness: 'A' 'C' prefix. */
  if (!(buf[0] == 'A' && buf[1] == 'C'))
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: original byte-to-API mapping (preR13 / AC1006 PoC). ---- */
  run_decode ((const unsigned char *)data, size);

  /* ---- Explore H8: synthesize an AC1021 (R2007) container. ----
   * decode_R2007 reads the r2007 header/section map and then calls
   * read_system_page with file-declared size_comp / size_uncomp /
   * repeat_count.  We cannot reproduce the full r2007 page layout here, but
   * we CAN drive the whole r2007 entry path (decode_R2007, read_r2007_init
   * via SINCE(R_2010) and the r2007 section/page machinery) with a buffer
   * that starts in the right dialect and whose size-shaped fields come from
   * the fuzzer's bytes.  This opens the route the earlier harnesses did not
   * take. */
  if (size >= 16)
    {
      size_t cap = size + 0x1000;
      unsigned char *buf = (unsigned char *)malloc (cap);
      if (buf)
        {
          memset (buf, 0, cap);
          /* AC1021 magic => R_2007 branch in dwg_decode. */
          memcpy (buf, "AC1021", 6);
          /* splice the fuzzer payload after the 6-byte magic so the
           * r2007 header/system-page size fields are fuzzer-controlled;
           * leave the range unclamped. */
          {
            size_t n = size;
            if (n > cap - 6)
              n = cap - 6;
            memcpy (buf + 6, data, n);
          }
          /* Carve explicit controlling fields for read_system_page's
           * page_size arithmetic (size_comp / size_uncomp / repeat_count)
           * and splat them at a few plausible offsets inside the r2007
           * header region so the fuzzer can steer the size math without
           * discovering the layout from scratch. */
          {
            uint64_t size_comp    = 0;
            uint64_t size_uncomp  = 0;
            uint64_t repeat_count = 0;
            size_t i;
            for (i = 0; i < 8 && i < size; i++)
              {
                size_comp    |= (uint64_t)data[i] << (8 * i);
                if (i + 8 < size)
                  size_uncomp |= (uint64_t)data[i + 8] << (8 * i);
                if (i + 16 < size)
                  repeat_count |= (uint64_t)data[i + 16] << (8 * i);
              }
            /* Scatter the carved size fields across the header area
             * (offsets within the AC1021 header where r2007 size
             * descriptors live).  Keep them raw / unclamped. */
            if (cap >= 0x80 + 24)
              {
                memcpy (buf + 0x20, &size_comp, sizeof (size_comp));
                memcpy (buf + 0x28, &size_uncomp, sizeof (size_uncomp));
                memcpy (buf + 0x30, &repeat_count, sizeof (repeat_count));
                memcpy (buf + 0x50, &size_uncomp, sizeof (size_uncomp));
                memcpy (buf + 0x58, &size_comp, sizeof (size_comp));
              }
          }

          {
            Dwg_Data dwg2;
            Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
            memset (&dwg2, 0, sizeof (dwg2));
            dat2.chain = buf;
            dat2.size = cap;
            /* Drive the real r2007 decode route. */
            if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
              dwg_free (&dwg2);
            else
              dwg_free (&dwg2);
          }
          free (buf);
        }
    }

  return 0;
}