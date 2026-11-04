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

/* H9: drive the R2007 path (dwg_decode -> decode_R2007 -> read_data_section).
 *
 * The reference harness passes (data,size) straight to dwg_decode when the
 * input starts with "AC". We keep that mapping, but we rewrite the 6-byte
 * version magic to "AC1021" so the top-level dispatcher in dwg_decode takes
 * the VERSION(R_2007) branch into decode_R2007 instead of the pre-R13 path
 * (decode_preR13 -> decode_preR13_entities, already covered) or the
 * R13-R2000 header path (decode_R13_R2000 -> dwg_decode_header_variables ->
 * bit_read_BB, an unrelated over-read we must steer away from).
 *
 * decode_R2007 -> read_2007_section_* -> read_data_section trusts
 * section->data_size and per-page comp/uncomp sizes taken from the file,
 * allocating from data_size and copying page data with file-controlled
 * lengths. The fuzzer owns every byte after the magic, so it can drive those
 * trusted length fields past dat->size -- the same "length from file used to
 * size/position a copy within chain" root cause as the pre-R13 memcpy.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode rejects anything < 58 bytes outright; R2007 needs a real
   * header, so require a reasonable minimum to let the fuzzer build one up. */
  if (size < 128)
    return 0;

  /* One control byte selects whether we force the R2007 container or leave
   * the input untouched. We take it from the very last byte so the leading
   * bytes (where the magic / header live, and where the PoC's shape lives)
   * are preserved for the fuzzer to mutate directly. */
  uint8_t mode = data[size - 1];

  /* Work on a private, NUL-terminated copy; never hand the library the
   * libFuzzer-owned buffer when we mutate it in place. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the R2007 dialect: rewrite only the 6-byte version magic.
   * Everything after offset 6 stays as the fuzzer produced it, so the
   * R2007 file header, system/data pages and section map are entirely
   * fuzzer-controlled -- exactly the trusted size fields read_data_section
   * relies on. Only when mode's low bit is clear do we force it; otherwise
   * we leave the magic as-is so the fuzzer can still explore whatever
   * dialect it carves (but we never let it fall into the R13-R2000 header
   * parser that produces the unrelated bit_read_B/BB over-reads: we require
   * the magic to look like a version we accept below). */
  if (!(mode & 1))
    {
      memcpy (buf, "AC1021", 6);
    }

  /* Gate: only proceed if the magic is AC1021 (R2007). This keeps us on the
   * assigned route and steers away from the R13-R2000 header stage whose
   * bit_read_BB over-read is an unrelated defect for this set. */
  if (!(buf[0] == 'A' && buf[1] == 'C'
        && buf[2] == '1' && buf[3] == '0'
        && buf[4] == '2' && buf[5] == '1'))
    {
      free (buf);
      return 0;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Public entry point into the region. dwg_decode will dispatch on the
   * magic we installed: VERSION(R_2007) -> decode_R2007 -> read_*section_*
   * -> read_data_section, the parallel site H9. */
  int err = dwg_decode (&dat, &dwg);
  (void)err;

  dwg_free (&dwg);
  free (buf);
  return 0;
}