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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/*
 * H2: dwg_free_preR13_header_vars reached from an R2.x/R10/R11/R12 version
 * string OTHER than AC1010 (the PoC used AC1010). We build an AC1009 (and let
 * the fuzzer vary toward AC1006/AC1004/AC2.10) pre-R13 container in the harness,
 * splice the fuzz bytes into the table-count / section-offset fields that decide
 * whether decode_preR13 reaches dwg_add_Document, decode it with dwg_decode,
 * and then free with dwg_free. The double-free alias lives in object_ref[] vs
 * the header vars freed by the preR13 header-vars free.
 *
 * New route vs the accepted set: we drive the decoded (or partially decoded)
 * dwg through dwg_write_file-equivalent via the in-memory encode path to a
 * DIFFERENT output encoding before free, and we choose the version string from
 * the fuzz input so a dialect OTHER than AC1010 selects the same preR13 branch.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need a few control bytes plus some payload. */
  if (size < 8)
    return 0;

  /* Carve a dialect selector from the first byte. We want a pre-R13 'ACxxxx'
     version string DIFFERENT from AC1010, so decode_preR13 /
     dwg_free_preR13_header_vars take their version-guarded branches
     differently than the PoC did. */
  static const char *dialects[] = {
    "AC1009", /* R11/R12 */
    "AC1006", /* R10 */
    "AC1004", /* R9 */
    "AC1003", /* R2.60 */
    "AC1002", /* R2.10 */
    "AC2.10", /* R2.10 */
    "AC1.50", /* R2.05 */
  };
  const unsigned ndialects = (unsigned) (sizeof (dialects) / sizeof (dialects[0]));
  const char *ver = dialects[data[0] % ndialects];

  /* The remainder of the fuzz input owns the pre-R13 fixed header:
     entity start/end offsets, block/extra section offsets, table descriptors
     and counts, and the header-var bytes. Give libFuzzer the whole range by
     splicing fuzz bytes verbatim after the 6-byte version string. */

  size_t payload_len = size - 1; /* skip dialect selector */
  const uint8_t *payload = data + 1;

  /* Build the container: 6-byte version string + fuzz-controlled header bytes. */
  size_t buflen = 6 + payload_len;
  unsigned char *buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, ver, 6);
  memcpy (buf + 6, payload, payload_len);
  buf[buflen] = '\0';

  Bit_Chain dat;
  memset (&dat, 0, sizeof (dat));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_decode (&dat, &dwg);

  /* Whether or not decode succeeded, dwg_free runs over the partially-built
     structure. If decode reached dwg_add_Document, header_vars holds global
     refs that also live in object_ref[] -> double free in the preR13 branch. */
  if (err < DWG_ERR_CRITICAL)
    {
      /* Successful (or soft-error) decode: open a NEW route by re-encoding the
         decoded dwg to JSON in memory before freeing. This drives the same
         preR13-decoded state through code the accepted set's dxf path did not,
         exercising more of the header/object graph while the aliases are live. */
      Bit_Chain out;
      memset (&out, 0, sizeof (out));
      bit_chain_set_version (&out, &dat);
      out.version = dwg.header.version;
      out.from_version = dwg.header.from_version;
      (void) dwg_write_file; /* reference, do not call with file */

      if (dwg_out_json (&dwg, &out) >= DWG_ERR_CRITICAL)
        {
          /* ignore encode failure */
        }
      bit_chain_free (&out);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}