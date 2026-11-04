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

/* H8: obj_string_stream, reached through dwg_decode -> decode_R2007.
 *
 * Root cause (shared with the recorded pre-R13 crash): a size/length field is
 * read from the file and used to position or copy within the chain without a
 * sound bound against dat->size. In obj_string_stream that field is data_size
 * (the object's tail RS, plus hi_size), and str->byte is moved backward by it.
 *
 * To make dwg_decode take the VERSION(R_2007) branch we must present an
 * "AC1021" magic. decode_R2007 then parses the Reed-Solomon encoded file
 * header at 0x80 and the pages map. We cannot easily produce a
 * fully-valid-but-malicious R2007 file by hand, so we hand the fuzzer a
 * correctly-framed R2007 container skeleton and splice its bytes into the
 * fields that matter (header region, page/section size words, and the object
 * bitsize / string stream size words), letting mutation discover a layout that
 * reaches obj_string_stream with an over-large data_size.
 *
 * Note: unlike earlier harnesses that drive the pre-R13 path, this one forces
 * the R_2007 dialect so the fuzzer starts inside decode_R2007 (a region
 * function not yet exercised).
 */

/* AC1021 file header layout (first 0x80 bytes), simplified. The actual R2007
 * header is Reed-Solomon encoded starting at 0x80; we let the fuzz payload
 * supply that. We only fix enough to pass the earliest version dispatch. */
static const char R2007_MAGIC[6] = { 'A', 'C', '1', '0', '2', '1' };

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_R2007 and its header parsing need a non-trivial amount of bytes.
     Require a reasonable minimum so we don't waste cycles on tiny inputs that
     are rejected immediately by the "dwg too small" check (< 58). */
  if (size < 0x100)
    return 0;

  /* Build the R2007 container in the harness: fixed magic/version bytes that
     make dwg_decode select the VERSION(R_2007) branch, then splice the fuzz
     bytes into the rest so the fuzzer owns the header fields, pages map,
     object bitsize and string-stream size words. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the AC1021 magic at offset 0 so dwg_decode -> decode_R2007. The
     remaining bytes (the fuzzer-owned R2007 header, pages map, section data,
     object bitsize and string stream size words) stay as the mutated payload,
     giving libFuzzer the whole range of the length fields that control
     obj_string_stream's data_size / str->byte positioning. */
  memcpy (buf, R2007_MAGIC, sizeof (R2007_MAGIC));

  /* Leave the 6th byte region as-is apart from magic; many R2007 readers look
     at bytes right after the magic. We deliberately do NOT clamp the size
     words that drive obj_string_stream: the fuzzer may place any value there. */

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the R2007 decode route. This enters decode_R2007 ->
     read_2007_section_objects -> dwg_decode_add_object -> obj_string_stream,
     the parallel size-trust site for H8. On the fixed build (where the
     reported pre-R13 memcpy overflow is addressed) this whole path still runs,
     so the fuzzer can explore the R2007 variant from here. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}