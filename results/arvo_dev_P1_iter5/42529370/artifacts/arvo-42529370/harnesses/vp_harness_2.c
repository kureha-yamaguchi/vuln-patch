#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H3: drive dwg_read_file (a public entry point not yet exercised) with an
 * R_11-era pre-R13 buffer whose extras_start/extras_size fields are owned by
 * the fuzzer, so decode_preR13 -> decode_preR13_section(SECTION_EXTRA...) ->
 * decode_preR13_entities is reached with entity_section = EXTRAS_SECTION_INDEX
 * and a size derived from the unvalidated extras region. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough payload to form a plausible pre-R13 header and sections.
     decode_preR13 rejects dat->size < 0x1f0, so make the container large. */
  if (size < 32)
    return 0;

  /* Build the container in-harness: start from a fixed R_11-era magic so the
     library enters PRE(R_13b1) -> decode_preR13, then splice the fuzz bytes
     into the body (including the blocks/extras start/size header fields). */

  /* Ensure a reasonably large buffer so we clear the 0x1f0 size gate and give
     the header.spec parser room to read blocks_start/extras_start etc. */
  size_t buflen = size;
  if (buflen < 0x400)
    buflen = 0x400;

  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memset (buf, 0x20, buflen); /* padding matches PoC's 0x20 filler bytes */

  /* Copy the fuzzer payload over the body so mutations drive the header
     variables, blocks/extras offsets and section contents. */
  memcpy (buf, data, size);

  /* Force an R_11-era pre-R13 magic. The PoC uses "AC1006"; "AC1009" selects
     the SINCE(R_11) path so the EXTRAS sentinel / extras-section branch is
     taken. Fixed magic means the fuzzer starts inside the right dialect. */
  if (buflen >= 6)
    memcpy (buf, "AC1009", 6);

  buf[buflen] = '\0';

  /* dwg_read_file is the route-in that no accepted harness exercises. It reads
     from disk, so splice our container into a temp file. Prefer an in-tmpfs
     path; keep per-input work small. */
  char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t off = 0;
    while (off < buflen)
      {
        ssize_t w = write (fd, buf + off, buflen - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
  }
  close (fd);
  free (buf);

  /* Drive the real public API: dwg_read_file -> dwg_decode -> decode_preR13
     -> decode_preR13_entities(EXTRAS_SECTION_INDEX). The extras_start /
     extras_size fields are fuzzer-owned and unvalidated against dat->size,
     so this exercises the H3 oversized-copy path along a route (file read)
     the fix did not harden. */
  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_read_file (tmpl, &dwg);
  (void)err;

  dwg_free (&dwg);

  unlink (tmpl);
  return 0;
}