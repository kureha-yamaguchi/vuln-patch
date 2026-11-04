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

/*
 * H10: read_system_page via dwg_decode -> decode_R2007 -> read_r2007_meta_data
 *      -> read_system_page -> decompress_r2007
 *
 * Route: build an AC1021 (R2007) container in-memory. The R2007 path is
 * entirely unexercised by the accepted set (which all drive the pre-R13
 * decode_preR13* path). We let the fuzzer control pages_map_offset,
 * size_comp, size_uncomp, and repeat_count in the R2007 header so that
 * read_system_page's trust of file-controlled lengths can be probed.
 *
 * The root cause is the same across all siblings: a length/offset field read
 * from the file chain is used to size/position a copy into/within the chain,
 * only partially checked against dat->size. read_system_page checks
 * size_comp/size_uncomp against dat->size and page_size against
 * dat->size - dat->byte, but then decompress_r2007 copies with the file's
 * own lengths.
 *
 * We carve the controlling fields explicitly from the fuzz bytes and give
 * libFuzzer the whole range (no clamping), then splice them into the R2007
 * header. The remaining fuzz bytes form the page/payload body.
 *
 * We also call a not-yet-exercised public entry point, dwg_version_struct,
 * on the detected version to open a distinct route that no accepted harness
 * takes.
 */

/* dwg_version_struct is declared in common.h (depth-2 region fn). */

/* R2007 file layout (simplified, enough to reach read_r2007_meta_data):
 *   offset 0x00: "AC1021" magic (6 bytes)
 *   up to 0x80 : padding
 *   0x80       : R2007 file header (encrypted in real files; we feed raw
 *                bytes so the decoder reads whatever we place here)
 *
 * The decoder reads the R2007 file header fields (pages_map_offset,
 * sizes, repeat_count, etc.) from the chain starting at 0x80. We make the
 * whole container controllable by the fuzzer past the fixed magic, so the
 * meta-data reader and read_system_page operate on fuzzer-supplied lengths.
 */

#define CONTAINER_MIN  0x400   /* give decode_R2007 enough bytes to walk */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need a few control bytes plus a usable payload. */
  if (size < 32)
    return 0;

  /* Carve controlling fields from the first bytes (whole range, unclamped). */
  uint32_t ctl_pages_map_offset;
  uint64_t ctl_size_comp;
  uint64_t ctl_size_uncomp;
  uint64_t ctl_repeat_count;

  memcpy (&ctl_pages_map_offset, data + 0, 4);
  memcpy (&ctl_size_comp,        data + 4, 8);
  memcpy (&ctl_size_uncomp,      data + 12, 8);
  memcpy (&ctl_repeat_count,     data + 20, 8);

  const uint8_t *payload = data + 28;
  size_t payload_len = size - 28;

  /* Build the AC1021 container. Allocate a buffer large enough to host the
   * fixed magic and header region, then splice fuzz-controlled fields into
   * the places the R2007 meta-data reader consults. */
  size_t total = CONTAINER_MIN;
  if (payload_len + 0x200 > total)
    total = payload_len + 0x200;

  unsigned char *buf = (unsigned char *)calloc (1, total + 1);
  if (!buf)
    return 0;

  /* Fixed version magic selecting the R2007 decode path. */
  memcpy (buf, "AC1021", 6);

  /* Fill the header window (0x06 .. 0x80) and the R2007 file header area at
   * 0x80 with payload bytes so the decoder reads fuzzer-controlled data. */
  {
    size_t hdr_region = total - 6;
    size_t ncopy = payload_len < hdr_region ? payload_len : hdr_region;
    memcpy (buf + 6, payload, ncopy);
  }

  /* Splice the explicitly-carved controlling integers into the R2007 file
   * header area starting at 0x80. These overlap the fields the meta-data
   * reader interprets as pages_map_offset / size_comp / size_uncomp /
   * repeat_count, so the fuzzer directly drives read_system_page's inputs.
   * We place them at several candidate offsets to raise the chance of
   * landing on the interpreted fields across header variants, but we do NOT
   * clamp them to safe values. */
  if (total >= 0x80 + 64)
    {
      unsigned char *h = buf + 0x80;
      memcpy (h + 0,  &ctl_pages_map_offset, 4);
      memcpy (h + 8,  &ctl_size_comp,        8);
      memcpy (h + 16, &ctl_size_uncomp,      8);
      memcpy (h + 24, &ctl_repeat_count,     8);
      /* duplicate at an alternate layout */
      memcpy (h + 32, &ctl_size_comp,        8);
      memcpy (h + 40, &ctl_size_uncomp,      8);
      memcpy (h + 48, &ctl_repeat_count,     8);
      memcpy (h + 56, &ctl_pages_map_offset, 4);
    }

  Bit_Chain dat;
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* New route: query the version struct of the detected header type. This
   * public entry point is not exercised by the accepted set. */
  {
    char magic[8];
    memset (magic, 0, sizeof (magic));
    memcpy (magic, buf, 6);
    Dwg_Version_Type v = dwg_version_hdr_type (magic);
    const struct dwg_versions *vs = dwg_version_struct (v);
    /* touch the result so it is not optimised out */
    if (vs)
      {
        volatile const char *p = (const volatile char *)vs;
        (void)p;
      }
  }

  /* Drive the R2007 decode path. On the fixed build this returns and the
   * fuzzer continues exploring; on the vulnerable build the trusted
   * length/offset copy in read_system_page / decompress_r2007 may fault. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}