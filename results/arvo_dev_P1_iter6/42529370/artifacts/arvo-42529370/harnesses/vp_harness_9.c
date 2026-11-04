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

/* H7: drive the R2007 (AC1021) decode path toward decompress_r2007.
 *
 * Route: dwg_decode -> decode_R2007 -> read_*_section / read_system_page
 *        -> decompress_r2007 (copy_compressed_bytes with file-declared sizes).
 *
 * The reference harness maps (data,size) straight into a Bit_Chain and calls
 * dwg_decode when the first two bytes are 'A','C'. We keep that exact mapping
 * (no length prefix, no re-encoding) but force the AC1021 magic at the head of
 * a freshly assembled buffer so the library starts inside the r2007 dialect
 * instead of the preR13 path the recorded PoC exercises. The remaining header
 * fields (section-map sizes, page sizes, compressed opcode/length bytes) stay
 * fuzzer-controlled, so src_size / dst_size that bound the decompressor's copy
 * come straight out of the mutated input.
 */

static int initialized = 0;

/* AC1021 == R_2007 magic. decode_R2007 is reached from dwg_decode via the
 * VERSION (R_2007) branch. */
static const char R2007_MAGIC[6] = { 'A', 'C', '1', '0', '2', '1' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;

  if (!initialized)
    {
      /* one-time, cheap: just mark the library touched via a pure helper */
      (void)dwg_version_type (R_2007);
      initialized = 1;
    }

  /* Need enough bytes for dwg_decode's own minimum (< 58 is rejected) plus
   * our forced magic. Keep it small so we run fast. */
  if (size < 64)
    return 0;

  /* Build the R2007 container in the harness: splice the fixed AC1021 magic
   * over the first 6 bytes, then hand the library the fuzzer's bytes verbatim
   * for everything that matters (section map, page sizes, compressed stream).
   * We do NOT clamp any size field: the decompressor's src_size/dst_size are
   * exactly what the fuzzer places in the header. */
  buflen = size;
  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  memcpy (buf, R2007_MAGIC, sizeof (R2007_MAGIC));
  buf[buflen] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Anchor: same bytes-to-API mapping as the reference harness (Bit_Chain ->
   * dwg_decode). This is the route into the region; the forced magic makes it
   * take the previously-unexercised decode_R2007 branch toward
   * decompress_r2007 rather than the preR13 path. */
  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Decode succeeded (or non-critical): exercise a couple of r2007-related
       * region helpers not touched by the preR13 harnesses, so that on the
       * fixed build the whole thing runs and the fuzzer explores onward. */
      read_r2007_init (&dwg);
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}