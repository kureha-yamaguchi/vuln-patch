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

/* Route H2: R2007 (AC1021) section-header decode.
 *
 *   dwg_read_file -> dwg_decode -> decode_R2007 -> read_r2007_meta_data
 *     -> read_2007_section_header -> dwg_decode_header_variables -> bit_read_B
 *
 * The accepted harnesses drive dwg_decode on an in-memory Bit_Chain with
 * AC1015; this one uses the file-based public entry point dwg_read_file
 * and forces the AC1021 dialect so the R2007 copy of the header-vars
 * decoder runs over a Reed-Solomon/decompressed heap buffer, where the
 * same per-bit CHK_OVERFLOW guard (byte == size slips through) applies to
 * a buffer sized by the decompressor rather than by the input file.
 *
 * We splice the fuzz bytes into the R2007 container after a fixed
 * 'AC1021' magic so the fuzzer starts inside the right branch, and we
 * let its mutations own the size / page-map / section fields.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode rejects anything smaller than 58 bytes outright. Keep a
     modest minimum so the R2007 file header region is present. */
  if (size < 128 || size > (1u << 20))
    return 0;

  /* Build the R2007 container in the harness:
     - bytes 0..5   : "AC1021" magic (forces the R2007 branch)
     - byte 6       : fixed NUL (version string terminator slot)
     - the rest     : fuzz-owned (R2007 file header @0x80, page/section
                      maps, AcDb:Header section payload, size fields).
     We overlay the fuzz bytes on top and then stamp the magic, so the
     fuzzer controls everything except the 6 magic bytes that select the
     dialect. */
  size_t n = size;
  unsigned char *buf = (unsigned char *)malloc (n + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, n);
  buf[n] = '\0';

  /* Stamp the AC1021 magic unconditionally so we always land in the
     R2007 decoder regardless of how the fuzzer mutated the head. */
  memcpy (buf, "AC1021", 6);
  buf[6] = '\0';

  /* Write to a temp file and drive the file-based public entry point.
     This is the new route: dwg_read_file -> dwg_decode (R2007). */
  char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
  int fd = mkstemp (tmpl);
  if (fd < 0)
    {
      free (buf);
      return 0;
    }

  {
    size_t off = 0;
    while (off < n)
      {
        ssize_t w = write (fd, buf + off, n - off);
        if (w <= 0)
          break;
        off += (size_t)w;
      }
    if (off != n)
      {
        close (fd);
        unlink (tmpl);
        free (buf);
        return 0;
      }
  }
  close (fd);
  free (buf);

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  /* dwg_read_file opens the file, builds a Bit_Chain, detects the
     AC1021 magic and routes into decode_R2007 -> read_r2007_meta_data
     -> read_2007_section_header -> dwg_decode_header_variables. The
     per-bit readers there run on a heap buffer sized by the
     decompressor; a short/truncated AcDb:Header section drives the
     cursor to byte == size and the CHK_OVERFLOW guard lets it through
     into bit_read_B. */
  (void)dwg_read_file (tmpl, &dwg);

  dwg_free (&dwg);
  unlink (tmpl);
  return 0;
}