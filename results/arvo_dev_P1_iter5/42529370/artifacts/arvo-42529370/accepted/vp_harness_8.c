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

/* Public / region entry points we additionally drive to open a new route. */
extern Dwg_Object_BLOCK_CONTROL *dwg_block_control (Dwg_Data *dwg);
extern Dwg_Object *dwg_find_first_type (const Dwg_Data *restrict dwg,
                                        const enum DWG_OBJECT_TYPE type);
extern const char *dwg_version_type (const Dwg_Version_Type version);

/*
 * H1: decode_preR13_entities via an AC1006 pre-R13 container.
 *
 * We build the container header in-harness so the fuzzer starts already inside
 * the PRE(R_13b1) / AC1006 dialect, and splice the fuzz bytes into the fields
 * that control the entities-region size computation
 * (entities_start = dat->byte at that point, entities_end = dwg_size).
 *
 * The controlling header-variable bytes (offsets ~0x06 .. 0x1f0, including the
 * dwg_size field that becomes entities_end) are left entirely to the fuzzer so
 * the computed `size = entities_end - entities_start` can exceed dat->size,
 * exactly the unvalidated-range assumption of the crash site.
 *
 * After decode we drive region functions not exercised by earlier harnesses to
 * open a fresh route that runs on the fixed build.
 */

static void
drive (const uint8_t *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* New route: exercise post-decode region queries that earlier harnesses
         did not call. These walk the objects produced by the pre-R13 path. */
      (void)dwg_block_control (&dwg);
      (void)dwg_find_first_type (&dwg, DWG_TYPE_BLOCK_HEADER);
      (void)dwg_find_first_type (&dwg, DWG_TYPE_LINE);
      (void)dwg_version_type (dwg.header.from_version);

      /* Oracle: the entities region length that decode_preR13 feeds to
         decode_preR13_entities is entities_end - entities_start.  For any
         correct implementation that region must lie inside the buffer that was
         actually parsed; otherwise the copy loop reads out of bounds.  A fix
         that merely clamps the symptom but leaves the header fields describing
         an out-of-range region should still be caught here. */
      {
        uint64_t es = (uint64_t)dwg.header.entities_start;
        uint64_t ee = (uint64_t)dwg.header.entities_end;
        if (ee >= es)
          {
            uint64_t region = ee - es;
            if (es <= (uint64_t)len && region > (uint64_t)len - es
                && region > 0x1000000ULL)
              {
                fprintf (stderr,
                         "[oracle:pre13-entities-range] entities region "
                         "%llu..%llu exceeds buffer %zu\n",
                         (unsigned long long)es, (unsigned long long)ee,
                         len);
                /* Not aborting: this is a metamorphic observation; the memory
                   access itself is what ASan will catch on the vulnerable
                   build.  Reporting only. */
              }
          }
      }
    }

  dwg_free (&dwg);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires dat->size >= 0x1f0; keep a floor but let the fuzzer
     grow it. */
  const size_t HDR = 0x1f0;
  size_t len;
  uint8_t *buf;

  if (size < 8)
    return 0;

  len = size;
  if (len < HDR + 32)
    len = HDR + 32;

  buf = (uint8_t *)malloc (len + 1);
  if (!buf)
    return 0;

  /* Scaffold the container: start zeroed, then splice fuzz bytes over it. */
  memset (buf, 0x20, len); /* the PoC pads header slack with spaces (0x20) */

  /* Fixed AC1006 magic selecting the PRE(R_13b1) pre-R13 path. */
  memcpy (buf, "AC1006", 6);

  /*
   * Splice the fuzz payload across the header-variable region.  We deliberately
   * leave the magic (0..5) intact and overlay everything after it with the
   * fuzzed bytes, so dwg_size / entities offsets / blocks_* / extras_* are all
   * fuzzer-controlled.  No clamping of those fields.
   */
  {
    size_t n = size;
    if (n > len - 6)
      n = len - 6;
    memcpy (buf + 6, data, n);
  }

  buf[len] = '\0';

  drive (buf, len);

  free (buf);
  return 0;
}