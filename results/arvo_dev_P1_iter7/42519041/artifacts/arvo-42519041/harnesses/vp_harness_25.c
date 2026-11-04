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

/* H1: read_2004_section_header
 *
 * Route: Bit_Chain{chain=buf,size} -> dwg_decode -> decode_R2004
 *        -> read_2004_section_header -> dwg_decode_header_variables
 *        -> bit_read_B / bit_read_BS
 *
 * The reference harness and all accepted harnesses dispatch AC1015 into
 * decode_R13_R2000.  This harness forces the R2004 (AC1018) branch so the
 * library takes decode_R2004 -> read_2004_section_header, which runs the SAME
 * per-bit header-variable readers over a HEAP buffer sized by the LZ77
 * decompressor (and the file-supplied decompressed-size / page-size fields),
 * not over the input file.  The off-by-one / end-of-buffer guard that lets
 * dat->byte == dat->size through is the same; here it fires on the
 * decompressor's buffer instead of the input.
 *
 * We keep the reference harness's byte-to-API mapping (chain=data,size=size,
 * single dwg_decode call) so the recorded PoC remains a valid seed, and only
 * splice the AC1018 magic over the leading version bytes so the fuzzer starts
 * inside the R2004 dialect instead of having to discover it.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* dwg_decode requires >= 58 bytes; keep a bit more for the R2004 header. */
  if (size < 128)
    return 0;

  /* Copy so we can overwrite the version magic without touching the PoC on
     disk; also lets the fuzzer vary everything after byte 6 freely. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force the R2004 dialect.  dwg_version_hdr_type ("AC1018") -> R_2004,
     which makes dwg_decode dispatch into decode_R2004 ->
     read_2004_section_header -> dwg_decode_header_variables. */
  memcpy (buf, "AC1018", 6);

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Drive the whole fuzzed R2004 container (file header, page map, section
     info, compressed AcDb:Header payload + decompressed-size fields) through
     the real public decode path. */
  (void)dwg_decode (&dat, &dwg);

  dwg_free (&dwg);
  free (buf);
  return 0;
}