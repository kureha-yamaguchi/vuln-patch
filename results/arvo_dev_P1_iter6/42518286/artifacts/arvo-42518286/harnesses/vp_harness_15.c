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

/* H1: drive the R13-R2000 header-vars free path (dwg_free_header_vars),
   the sibling of the pre-R13 header-vars free named in the crash.

   Route: splice an R13+ magic ("AC1015" => R_2000) into the front of the
   fuzz bytes so that dwg_decode produces a dwg with header.version >= R_13.
   dwg_free then takes the `else` branch into dwg_free_header_vars instead of
   dwg_free_preR13_header_vars. The same alias/double-free assumption lives
   there (header FIELD_HANDLE refs created via dwg_add_handleref/dwg_new_ref,
   also registered in dwg->object_ref[]).

   We also drive the decoded state through dwg_encode (a public entry point
   not used by the pre-R13 free harnesses) before freeing, so on the fixed
   build the whole harness runs and explores encode+free around this region.
*/

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t buflen;
  static const char magic[6] = { 'A', 'C', '1', '0', '1', '5' }; /* R_2000 */

  if (size < 2)
    return 0;

  /* Build the R13+ container in the harness: fixed AC1015 magic + fuzz bytes.
     Keep the PoC's bytes-to-API mapping: whatever follows the magic is the
     file body, passed directly as dat.chain (no length prefix, no re-encode).
     If the input already starts with 'AC', overwrite only the 6 version bytes
     so the fuzzer's own magic mutations still reach decode but the version is
     pinned into the R13-R2000 range we want to exercise. */
  buflen = size;
  if (buflen < 6)
    buflen = 6;
  buf = (unsigned char *) malloc (buflen + 1);
  if (!buf)
    return 0;

  if (size >= 2 && data[0] == 'A' && data[1] == 'C')
    {
      /* copy the fuzzed file, then force the version string to AC1015 */
      memcpy (buf, data, size);
      memcpy (buf, magic, 6);
      buflen = size;
    }
  else
    {
      /* prepend AC1015 magic, append the fuzz payload */
      memcpy (buf, magic, 6);
      if (size > 6)
        {
          memcpy (buf + 6, data + 6, size - 6);
          buflen = size;
        }
      else
        buflen = 6;
    }
  buf[buflen] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* New route into the region: if decode gave us an R13+ dwg, exercise the
     public encoder on the freshly decoded state before freeing. This forces
     the encode path to walk the same header-var / object_ref aliases that
     dwg_free_header_vars will later release, and keeps the harness doing real
     work on the fixed build (where the known free-site crash is gone). */
  if (dwg.header.version >= R_13)
    {
      Bit_Chain out = { NULL, 0, 0, 0, 0 };
      bit_chain_set_version (&out, &dat);
      /* encode may fail; we don't care about the result, only the traversal */
      (void) dwg_encode (&dwg, &out);
      if (out.chain)
        bit_chain_free (&out);
    }

  /* Anchor: free along the R13+ header-vars branch (dwg_free_header_vars). */
  dwg_free (&dwg);
  free (buf);
  return 0;
}