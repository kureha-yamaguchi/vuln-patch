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

/* Drive the R2007 (AC1021) container path into decode_R2007 -> read_data_section.
 * This is a different dialect/parser stage than the preR13 anchor, reaching
 * region functions (decode_R2007, read_r2007_init, dwg_block_control,
 * dwg_get_first_object) that no accepted harness exercises, while probing the
 * same unchecked-section-length-vs-buffer root cause (H8).
 */

static int initialized = 0;

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  if (!initialized)
    {
      initialized = 1;
    }

  /* dwg_decode requires >= 58 bytes and a plausible header. */
  if (size < 128)
    return 0;

  /* Own a mutable copy so we can splice the R2007 magic into the first
     6 bytes, steering dwg_decode's dispatcher to decode_R2007 ->
     read_data_section, the H8 site. The rest of the bytes (including the
     fuzzer's mutations of the PoC) populate the r2007 file header, section
     map, page map, data_size and page decomp sizes — all fuzzer-controlled,
     exactly the fields the root-cause statement says are unchecked. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the AC1021 (R_2007) version code so the dispatcher takes the
     R2007 compressed-section branch rather than the preR13 branch the
     anchor harnesses already walk. We only overwrite the 6 magic bytes;
     every other header/section/page field stays under fuzzer control. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '2';
  buf[5] = '1';

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Enter the region through dwg_decode's R2007 dispatch. On the vulnerable
     build, an unchecked section->data_size vs. page copy length in
     read_data_section overreads the backing buffer, matching the H8
     hypothesis. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* ---- Oracle: cross-check parsed section bounds against the real buffer.
     Any correct implementation must keep every decoded section's declared
     byte range within the input it was decoded from. If the library accepted
     a section whose start+size runs past dat.size, that is the unchecked
     trusted-length assumption surviving even without an ASan trip. */
  for (unsigned i = 0; i < dwg.header.num_sections; i++)
    {
      /* section[].address / .size are file-supplied offsets/lengths. */
      BITCODE_RLL addr = (BITCODE_RLL)dwg.header.section[i].address;
      BITCODE_RLL ssize = (BITCODE_RLL)dwg.header.section[i].size;
      if (ssize == 0)
        continue;
      /* Only flag absurd ranges clearly beyond any plausible slack, to avoid
         false positives from intentional compressed/decompressed indirection.
         A section whose on-disk range exceeds the file by more than the whole
         file size cannot be a valid in-file offset. */
      if (addr <= (BITCODE_RLL)size
          && ssize <= (BITCODE_RLL)0x2f000000
          && addr + ssize > (BITCODE_RLL)size + (BITCODE_RLL)size)
        {
          fprintf (stderr,
                   "[oracle:r2007-section-range] section %u addr=%llu "
                   "size=%llu exceeds file (%zu)\n",
                   i, (unsigned long long)addr, (unsigned long long)ssize,
                   size);
          abort ();
        }
    }

  /* Exercise uncovered region accessors over the decoded model to keep the
     new route doing real work on the fixed build. */
  {
    Dwg_Object_BLOCK_CONTROL *bc = dwg_block_control (&dwg);
    (void)bc;
    Dwg_Object *first = dwg_get_first_object (&dwg, DWG_TYPE_BLOCK_HEADER);
    (void)first;
  }

  dwg_free (&dwg);
  free (buf);
  return 0;
}