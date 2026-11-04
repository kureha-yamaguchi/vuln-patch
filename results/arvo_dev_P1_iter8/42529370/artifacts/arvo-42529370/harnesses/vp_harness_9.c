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

/* H8: route into decode_R2007 / decode_R2004 -> read_data_section.
 * The accepted harness set drives the preR13 (AC1006) path; none of them
 * take the AC1021/AC1018 branch of dwg_decode. We force that dialect by
 * splicing a fixed R2007/R2004 magic at the head of the buffer, then let
 * the fuzzer own every byte that becomes section->data_size and the page
 * decomp sizes consumed by read_data_section. Same bytes-to-API mapping as
 * the reference harness: (data,size) -> dat.chain/dat.size -> dwg_decode. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t need;

  /* dwg_decode rejects anything < 58 bytes, and decode_R2004/R2007 read a
   * larger file header; give it enough room so we actually reach the
   * section-map / read_data_section machinery rather than an early bail. */
  if (size < 128)
    return 0;

  /* Select the R2007 vs R2004 container from one carved byte, so the fuzzer
   * can flip between decode_R2007 and decode_R2004 (both unexercised). */
  const char *magic;
  if (data[0] & 1)
    magic = "AC1021"; /* R_2007  -> decode_R2007 */
  else
    magic = "AC1018"; /* R_2004  -> decode_R2004 */

  need = size;
  buf = (unsigned char *)malloc (need + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Splice the fixed 6-byte magic so dwg_decode routes to the R2004/R2007
   * branch instead of forcing the fuzzer to rediscover it. Everything after
   * byte 6 (the file header, section/page maps, data_size fields) stays
   * fuzzer-controlled: data_size is only capped at 790Mb in read_data_section
   * and is never bounded against actual page/buffer sizes. */
  memcpy (buf, magic, 6);

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  dat.opts = 0;

  /* Real public API into the touched region. The R2004/R2007 decoders call
   * read_r2007_init, read_file_header, read_sections_map, read_pages_map and
   * finally read_data_section with the fuzzer-owned section->data_size and
   * page sizes -- the same unvalidated-length-vs-buffer assumption as the
   * preR13 entities overread, on a different format/path. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}