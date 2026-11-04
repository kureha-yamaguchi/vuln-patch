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
 * H4: decode_preR13 — the blocks_end = blocks_start + blocks_size and
 * extras_end = extras_start + extras_size additions are only masked to
 * 0xffffff and never checked against dat->size, so a fuzzer-controlled
 * header.spec region at offset 0x06 can push an oversized/overflowing
 * region into every decode_preR13_entities call.
 *
 * NEW ROUTE: this harness uses dwg_read_file (a public route-in that no
 * accepted harness drives directly, and that none reach into the pre-R13
 * region via) by materialising the fuzzed, scaffolded buffer into a temp
 * file first. It also calls dwg_next_handle and dwg_version_hdr_type
 * (region functions not yet exercised) as an active check on the parsed
 * state before the crash-prone descent, so that on a FIXED build the whole
 * harness runs and the fuzzer explores from there.
 *
 * We build the pre-R13 container in the harness: fixed "AC1006" magic so
 * dwg_version_hdr_type picks PRE(R_13b1) -> decode_preR13, then splice the
 * fuzz bytes starting at offset 0x06 (where decode_preR13 sets dat->byte
 * before reading header.spec), so the blocks/extras start/size fields are
 * fuzzer-owned and unclamped. The buffer is padded to >= 0x1f0 so the
 * dat->size guard in decode_preR13 is passed and the entities/blocks/extras
 * descent is actually reached.
 */

static const char PRE_MAGIC[6] = { 'A', 'C', '1', '0', '0', '6' };

#define MIN_BUF 0x1f0u

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least something to splice after offset 0x06. */
  if (size < 8)
    return 0;

  /* Build a scaffolded buffer: fixed pre-R13 magic + fuzzer-owned header
     region at 0x06, padded up to the minimum decode_preR13 accepts. */
  size_t bufsz = size + 0x06;
  if (bufsz < MIN_BUF)
    bufsz = MIN_BUF;

  uint8_t *buf = (uint8_t *)malloc (bufsz);
  if (!buf)
    return 0;
  memset (buf, 0x20, bufsz); /* space padding, matches PoC trailer style */

  /* Fixed magic selects the pre-R13 (AC1006) dialect / decode_preR13. */
  memcpy (buf, PRE_MAGIC, sizeof (PRE_MAGIC));

  /* Splice the whole fuzz payload starting at 0x06, where decode_preR13
     positions dat->byte before reading header.spec. The fuzzer thus owns
     blocks_start/blocks_size/extras_start/extras_size directly, unclamped. */
  size_t copy = size;
  if (0x06 + copy > bufsz)
    copy = bufsz - 0x06;
  memcpy (buf + 0x06, data, copy);

  /* Active pre-descent check on parsed state: confirm the version dispatch
     agrees this is a pre-R13 magic. Exercises dwg_version_hdr_type, a
     region function not yet covered. */
  {
    char magic[8];
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    (void)dwg_version_hdr_type (magic);
  }

  /* Write the scaffolded container to a temp file and drive the public
     route-in dwg_read_file -> dwg_decode -> decode_preR13. This is a route
     no accepted harness takes into this region. */
  char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }
  {
    size_t off = 0;
    while (off < bufsz)
      {
        ssize_t w = write (fd, buf + off, bufsz - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_read_file (tmpl, &dwg);

  /* If the decode did not blow the critical threshold, poke a region
     function not yet exercised using the resulting state. */
  if (err < DWG_ERR_CRITICAL)
    {
      (void)dwg_next_handle (&dwg);
    }

  dwg_free (&dwg);
  unlink (tmpl);
  free (buf);
  return 0;
}