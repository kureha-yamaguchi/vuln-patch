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
 * H1: read_2004_section_header route.
 *
 * Root cause: the R13-R2000 header-variable decoder (and its R2004/R2010+
 * siblings) read bit fields from a section buffer, trusting the per-field
 * CHK_OVERFLOW guard which allows dat->byte == dat->size (one past the end).
 *
 * The PoC is an AC1015 (R2000) file that drives decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B.  This harness instead drives the
 * SECTION-PAGED R2004/R2010+ dialects (AC1018 / AC1024 / AC1027), whose
 * decode_R2004 -> read_2004_section_header path runs the SAME header-variable
 * decoder over a buffer sized by the LZ77 decompressor rather than by the
 * input file.  The fix in the R13 path may not harden this copy.
 *
 * The fuzzer owns the whole container after the 6-byte magic: the encrypted
 * R2004 file header, the section page map, section info entries, and the
 * compressed AcDb:Header payload.  We splice the fuzz bytes directly behind a
 * chosen version magic so libFuzzer starts inside the paged dialect instead of
 * having to rediscover it from the R2000 PoC.
 *
 * We do NOT re-encode the fuzz bytes: once the container is assembled we pass
 * the whole buffer to dwg_decode exactly as the reference harness does.
 */

/* Section-paged version magics we rotate across so the fuzzer visits
   read_2004_section_header (R2004) and the R2010+ variant (read_r2007_init
   then decode_R2004). */
static const char *const kPagedMagics[] = {
  "AC1018", /* R2004  -> decode_R2004 */
  "AC1024", /* R2010  -> read_r2007_init + decode_R2004 */
  "AC1027", /* R2013  -> read_r2007_init + decode_R2004 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need at least a byte to choose a dialect plus some body. The library
     itself rejects anything < 58 bytes, so demand a comfortable minimum. */
  if (size < 64)
    return 0;

  /* Carve the dialect selector from the first byte: give libFuzzer the full
     range over which paged magic to use; do not clamp to one. */
  uint8_t sel = data[0];
  const char *magic = kPagedMagics[sel % (sizeof(kPagedMagics) / sizeof(kPagedMagics[0]))];

  /* Body is everything after the selector byte. */
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  /* Build the container in the harness: 6-byte version magic followed by the
     fuzz-owned bytes, which become the encrypted R2004 file header, section
     page map, section info and the compressed AcDb:Header payload. */
  size_t total = 6 + body_len;
  unsigned char *buf = (unsigned char *)malloc(total + 1);
  if (!buf)
    return 0;
  memcpy(buf, magic, 6);
  memcpy(buf + 6, body, body_len);
  buf[total] = '\0'; /* harmless NUL guard */

  Dwg_Data dwg;
  Bit_Chain dat;

  memset(&dwg, 0, sizeof(dwg));
  memset(&dat, 0, sizeof(dat));
  dat.chain = buf;
  dat.size = total;
  dat.byte = 0;
  dat.bit = 0;

  /* Same bytes-to-API mapping as the reference harness: hand the whole buffer
     straight to dwg_decode.  For the paged magics this routes through
     decode_R2004 / read_2004_section_header (and read_r2007_init first for
     R2010+), reaching dwg_decode_header_variables -> bit_read_B along a path
     the R13-path fix did not touch. */
  if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
      int err = dwg_decode(&dat, &dwg);
      (void)err;
    }

  dwg_free(&dwg);
  free(buf);
  return 0;
}