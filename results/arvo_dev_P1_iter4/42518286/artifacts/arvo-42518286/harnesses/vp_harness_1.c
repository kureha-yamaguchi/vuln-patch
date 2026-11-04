/*****************************************************************************/
/* H2 harness: dwg_free_header_vars (R13+ branch of dwg_free)                */
/*                                                                           */
/* Root cause under test: header-variable handle refs alias the global       */
/* object_ref array; dwg_free assumes each handleref is owned by exactly one  */
/* container but frees it both in the header-var free path and in the         */
/* object_ref loop -> double free.                                           */
/*                                                                           */
/* The PoC selects the preR13 path via the 'AC1010' magic. This sibling      */
/* harness forces the R13+ dialect ('AC1012'..'AC1032') so dwg_free takes    */
/* the dwg_free_header_vars else-branch instead, exercising the parallel     */
/* alias-with-object_ref assumption for post-R13 headers.                    */
/*****************************************************************************/

/* Keep this include block VERBATIM and FIRST (compat headers may shadow). */
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* The set of R13+ version magics understood by the decoder's version
 * detection. We pick one per fuzz input so libFuzzer can explore the whole
 * R13+ dialect family while keeping the preR13-shaped PoC bytes as the
 * payload after the magic. */
static const char *const r13plus_magic[] = {
  "AC1012", /* R_13   */
  "AC1014", /* R_14   */
  "AC1015", /* R_2000 */
  "AC1018", /* R_2004 */
  "AC1021", /* R_2007 */
  "AC1024", /* R_2010 */
  "AC1027", /* R_2013 */
  "AC1032", /* R_2018 */
};
static const size_t n_r13plus = sizeof (r13plus_magic) / sizeof (r13plus_magic[0]);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Need at least the version magic (6) plus one selector byte + payload. */
  if (size < 8)
    return 0;

  /* First byte selects which R13+ dialect to force; fuzzer owns it. */
  size_t sel = data[0] % n_r13plus;
  const char *magic = r13plus_magic[sel];

  /* The remaining bytes are the payload, kept as-is (same bytes-to-API
   * mapping as the reference harness: raw buffer straight into dwg_decode).
   * We only overwrite the leading 6-byte version tag so the decoder enters
   * the R13+ branch; everything after that (the header-variable handle
   * fields, the 0xffffffff handle values, offsets, etc.) stays fuzzer-owned
   * so the controlling fields are not clamped. */
  const uint8_t *payload = data + 1;
  size_t payload_size = size - 1;

  /* payload_size >= 7 here. Build an in-memory buffer: 6-byte magic + rest. */
  unsigned char *buf = (unsigned char *) malloc (payload_size);
  if (!buf)
    return 0;
  memcpy (buf, payload, payload_size);
  /* Splice the fixed R13+ version magic into the first 6 bytes. */
  memcpy (buf, magic, 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = payload_size;
  dat.byte = 0;
  dat.bit = 0;

  /* Decode. On critical error the partial dwg is still freed below, which is
   * exactly the cleanup path we want to interrogate: dwg_free will take the
   * version >= R_13 branch and run dwg_free_header_vars, then free the
   * global object_ref array. If a header-var handleref aliases an
   * object_ref entry, the double free fires here. */
  (void) dwg_decode (&dat, &dwg);

  /* Always free: this is the frame under analysis. Never touch dwg after. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}