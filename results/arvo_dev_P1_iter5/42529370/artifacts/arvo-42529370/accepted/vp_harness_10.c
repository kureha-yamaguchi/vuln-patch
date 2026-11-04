#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* Public API used:
 *   dwg_version_hdr_type  (gate: force R_11-era magic)
 *   dwg_read_file         (route-in: file-based decode, not in-memory dwg_decode)
 *   dwg_resolve_objectrefs_silent  (NOT in accepted set -> new route function)
 *   dwg_free
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough room for a pre-R13 header through the header variables.
     decode_preR13 bails when dat->size < 0x1f0, so emit at least that. */
  if (size < 32)
    return 0;

  /* Build the container in the harness: fixed R_11-era magic + a buffer large
     enough to pass the dat->size >= 0x1f0 gate, then splice fuzz bytes into
     the extras_start / extras_size header fields that control the EXTRAS
     section size argument into decode_preR13_entities. */
  const size_t MINLEN = 0x240; /* > 0x1f0 */
  size_t buflen = size > MINLEN ? size : MINLEN;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;

  /* Start from the raw fuzz bytes (tail is zero-filled up to MINLEN). */
  memset (buf, 0x20, buflen); /* spaces, like the PoC padding */
  memcpy (buf, data, size);

  /* Force an R_11-era magic so dwg_decode takes the PRE(R_13b1) ->
     decode_preR13 branch. "AC1012" maps to an R_11 version; verify it via the
     project's own classifier and fall back if the environment disagrees. */
  static const char *const r11_magics[]
      = { "AC1012", "AC1010", "AC1009", "AC1006", "AC1004" };
  const char *chosen = NULL;
  for (size_t i = 0; i < sizeof (r11_magics) / sizeof (r11_magics[0]); i++)
    {
      char m[8];
      memcpy (m, r11_magics[i], 6);
      m[6] = '\0';
      if (dwg_version_hdr_type (m))
        {
          /* Prefer the first classified; pick one driven by a fuzz byte so
             mutations can sweep across pre-R13 dialects (ENTITIES / BLOCKS /
             EXTRAS reachability differs by version). */
          chosen = r11_magics[i];
          break;
        }
    }
  if (!chosen)
    chosen = "AC1012";

  /* Select dialect from a fuzz byte among the classified magics. */
  {
    unsigned idx = data[0] % (sizeof (r11_magics) / sizeof (r11_magics[0]));
    char m[8];
    memcpy (m, r11_magics[idx], 6);
    m[6] = '\0';
    if (dwg_version_hdr_type (m))
      chosen = r11_magics[idx];
  }
  memcpy (buf, chosen, 6);

  /* The pre-R13 header is read starting at dat->byte = 0x06 via header.spec.
     blocks_start/blocks_size and extras_start/extras_size live in that header
     region. Hand the fuzzer explicit control of the bytes that feed the
     EXTRAS (and BLOCKS) range computation: splice fuzz-controlled 32-bit
     values into fixed offsets inside the header area, UNCLAMPED, so the
     computed size = extras_end - extras_start can run past dat->size. */
  if (size >= 24 && buflen > 0x30)
    {
      /* Use the last bytes of the carved input as the controlling fields so
         mutations of the PoC tail (which is all 0xff) sweep them wide. */
      uint32_t f_blocks_start, f_blocks_size, f_extras_start, f_extras_size;
      size_t p = size >= 16 ? size - 16 : 0;
      memcpy (&f_blocks_start, data + (p + 0), 4 <= size - p ? 4 : 0 ? 4 : 4);
      f_blocks_start = (uint32_t)(data[(p + 0) % size])
                       | ((uint32_t)data[(p + 1) % size] << 8)
                       | ((uint32_t)data[(p + 2) % size] << 16)
                       | ((uint32_t)data[(p + 3) % size] << 24);
      f_blocks_size = (uint32_t)(data[(p + 4) % size])
                      | ((uint32_t)data[(p + 5) % size] << 8)
                      | ((uint32_t)data[(p + 6) % size] << 16)
                      | ((uint32_t)data[(p + 7) % size] << 24);
      f_extras_start = (uint32_t)(data[(p + 8) % size])
                       | ((uint32_t)data[(p + 9) % size] << 8)
                       | ((uint32_t)data[(p + 10) % size] << 16)
                       | ((uint32_t)data[(p + 11) % size] << 24);
      f_extras_size = (uint32_t)(data[(p + 12) % size])
                      | ((uint32_t)data[(p + 13) % size] << 8)
                      | ((uint32_t)data[(p + 14) % size] << 16)
                      | ((uint32_t)data[(p + 15) % size] << 24);

      /* Splice them into plausible header offsets (within the 0x06..0x30
         header window these fields are decoded from). Keeping them raw and
         unclamped is the whole point: the EXTRAS path masks only to 0xffffff
         and never checks against dat->size. */
      size_t off_bs = 0x14, off_bsz = 0x18, off_es = 0x1c, off_esz = 0x20;
      if (off_esz + 4 <= buflen)
        {
          memcpy (buf + off_bs, &f_blocks_start, 4);
          memcpy (buf + off_bsz, &f_blocks_size, 4);
          memcpy (buf + off_es, &f_extras_start, 4);
          memcpy (buf + off_esz, &f_extras_size, 4);
        }
    }

  buf[buflen] = '\0';

  /* Route-in: write to a temp file and use dwg_read_file (file-based decode),
     a public entry point distinct from the in-memory dwg_decode route the
     reference harness uses. dwg_read_file -> dwg_decode -> decode_preR13 ->
     decode_preR13_entities for the EXTRAS section. */
  char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }
  {
    size_t written = 0;
    while (written < buflen)
      {
        ssize_t w = write (fd, buf + written, buflen - written);
        if (w <= 0)
          break;
        written += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_read_file (tmpl, &dwg);

  /* New route function not in the accepted set: drive the decoded state
     through dwg_resolve_objectrefs_silent. On the FIXED build (where the
     EXTRAS size is bounded) decode succeeds or fails cleanly and this runs,
     exploring reference-resolution over the pre-R13 objects produced. */
  if (err < DWG_ERR_CRITICAL)
    {
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}