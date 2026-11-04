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

/*
 * H2: decode_preR13_entities reached via decode_preR13_section(SECTION_BLOCK)
 * for the BLOCKS section on a pre-R13 R_10/R_11 dialect.
 *
 * In decode_preR13, PRE(R_2_0b) { ...return error; } short-circuits before the
 * SECTION_BLOCK decode. By selecting a version >= R_2_0b (we use an R_10/R_11
 * magic, e.g. "AC1.40" / "AC1009"), that early return is NOT taken, so
 * decode_preR13_section(SECTION_BLOCK) runs. It passes blocks_start/blocks_size
 * (masked only to 0xffffff, never checked vs dat->size) down to
 * decode_preR13_entities, giving the same size-overflow memcpy path on a
 * different section.
 *
 * Route novelty: driven through dwg_read_file (file route-in) rather than the
 * in-memory dwg_decode path the reference harness uses, exercising the file
 * read plumbing before reaching decode_preR13.
 *
 * We build the container ourselves: fixed magic selecting the dialect, then
 * splice fuzz bytes into the header so blocks_start/blocks_size (and the whole
 * header-variable region) are fuzzer-owned, while keeping the overall buffer
 * large enough (>= 0x1f0) to clear decode_preR13's size gate.
 */

/* Candidate pre-R13 magics that are >= R_2_0b so the early return is skipped. */
static const char *const magics[] = {
  "AC1.40", /* R_10 / R_11 era */
  "AC1009", /* R_11/R_12 */
  "AC1.50",
  "AC1002",
  "AC1003",
  "AC1004",
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need enough to fill a plausible pre-R13 header beyond 0x1f0. */
  const size_t MINBUF = 0x220;
  if (size < 8)
    return 0;

  /* Choose dialect magic from the first byte: lets the fuzzer explore
     different pre-R13 version-dispatch paths (all skip the R_2_0b return). */
  const char *magic = magics[data[0] % (sizeof (magics) / sizeof (magics[0]))];

  size_t buflen = size + MINBUF;
  uint8_t *buf = (uint8_t *)calloc (1, buflen);
  if (!buf)
    return 0;

  /* Lay down the magic (6 bytes) + version padding the loader expects. */
  memset (buf, 0x20, 16);
  size_t mlen = strlen (magic);
  memcpy (buf, magic, mlen);
  buf[mlen] = '\0';

  /* Splice the fuzz payload across the header region starting just after the
     magic, so header fields including blocks_start/blocks_size,
     extras_start/extras_size and the header variables are fuzzer-controlled.
     We deliberately do NOT clamp these values. */
  {
    size_t off = 16;
    size_t avail = buflen - off;
    size_t cp = size < avail ? size : avail;
    /* skip the first byte already consumed for magic selection */
    if (cp > 1)
      memcpy (buf + off, data + 1, cp - 1);
  }

  /* decode_preR13 reads blocks_start/blocks_size etc. from header.spec at
     dat->byte = 0x06. Make sure some high bytes land there so the computed
     size (blocks_end - blocks_start) can exceed dat->size. Place large values
     at a few header offsets but keep them within our buffer; actual field
     layout is version-dependent, so we let the fuzzer's splice drive it and
     just bias a couple of words upward. */
  if (buflen > 0x20)
    {
      /* bias bytes at offsets that commonly hold section addresses/sizes */
      buf[0x08] = data[(size > 2) ? 2 % size : 0];
      buf[0x09] = 0xff;
      buf[0x0a] = 0xff;
      buf[0x0b] = 0x00;
    }

  /* Write to a temp file to exercise the dwg_read_file route. */
  char tmpl[] = "/tmp/llvmfuzz_h2_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }
  ssize_t wr = write (fd, buf, buflen);
  close (fd);
  free (buf);
  if (wr != (ssize_t)buflen)
    {
      unlink (tmpl);
      return 0;
    }

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* Route-in: file read path, which lands in dwg_decode -> decode_preR13 ->
     decode_preR13_section(SECTION_BLOCK) -> decode_preR13_entities for the
     BLOCKS section. */
  (void)dwg_read_file (tmpl, &dwg);

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}