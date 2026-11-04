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

/* H4: reach decode_preR13_section_hdr (BLOCK/LAYER/STYLE/LTYPE/VIEW).
 *
 * decode_preR13() reads the 5 table-section headers from file-controlled
 * RS counts + RL addresses right after the fixed header (dat->byte = 0x06 ..),
 * BEFORE any entity bytes are copied.  Those counts/addresses are trusted and
 * never bounded against dat->size -- the same root cause that overflows the
 * entity memcpy.  We keep the reference harness's byte->API mapping (pass the
 * raw buffer straight to dwg_decode via a Bit_Chain) so the recorded PoC stays
 * a valid seed, but we explicitly carve and stamp the early header-area bytes
 * that feed the section-table decode so the fuzzer can drive this site into
 * out-of-range counts/offsets.
 *
 * New route vs. accepted harnesses: we exercise dwg_version_hdr_type /
 * dwg_version_type on the carved magic (uncovered depth-1 functions that gate
 * the SINCE/PRE version branches in decode_preR13), and we steer the section
 * header fields rather than the entity size field.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* decode_preR13 rejects dat->size < 0x1f0; give it room so we actually
     reach the section-table and header-variable reads. */
  if (size < 0x200)
    return 0;

  /* Own a mutable copy so we can stamp controlling fields without mutating
     the fuzzer's buffer. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force a preR13 magic so dwg_decode routes into decode_preR13().
     AC1006 == R_11 era, which is what the PoC uses; this keeps the anchor. */
  memcpy (buf, "AC1006", 6);

  /* Probe the uncovered version-classification path with the carved magic. */
  {
    char magic[8];
    Dwg_Version_Type v;
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    v = dwg_version_hdr_type (magic);
    (void)dwg_version_type (v);
  }

  /*
   * The 5 table-section headers are decoded from the region starting at
   * dat->byte = 0x06 via header.spec, then decode_preR13_section_hdr reads
   * RS counts and RL addresses for BLOCK/LAYER/STYLE/LTYPE/VIEW.  We carve
   * steering bytes from the tail of the fuzz input and stamp them into the
   * header region so libFuzzer can drive the section-table counts/addresses
   * out of range.  Values are NOT clamped: full range is intentional.
   */
  {
    size_t steer_off = size - 32; /* take controlling bytes from the tail */
    size_t hdr_region = 0x06;     /* where decode_preR13 starts reading */
    size_t i;
    /* Spread 20 steering bytes across the pre-header-variables area so the
       RS/RL count+address fields of the five section headers vary widely. */
    for (i = 0; i < 20 && hdr_region + i < 0x5e && steer_off + i < size; i++)
      {
        /* XOR-blend rather than overwrite wholesale, so the original PoC
           shape is preserved but mutations reach the section fields. */
        buf[hdr_region + i] ^= data[steer_off + i];
      }
  }

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.version = 0;
  dat.from_version = 0;

  memset (&dwg, 0, sizeof (dwg));

  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      (void)dwg_decode (&dat, &dwg);
      dwg_free (&dwg);
    }

  free (buf);
  return 0;
}