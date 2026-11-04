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

/* Route targeting H3: obj_string_stream in the R2007 (AC1021) path.
 *
 * Anchor: feed the raw (data, size) bytes to dwg_decode exactly as the
 * reference harness does (chain = data, size = size), so the recorded
 * AC1015 PoC still reaches decode_R13_R2000 -> dwg_decode_header_variables
 * -> bit_read_B unchanged.
 *
 * Explore: build a SECOND in-memory buffer whose version magic is rewritten
 * to "AC1021" (R_2007) so dwg_decode dispatches into decode_R2007, the copy
 * of the header-vars / object decoder that runs obj_string_stream over a
 * separate string stream guarded only by CHK_OVERFLOW. The fuzzer's
 * mutations of the body bytes vary the MS size / RL bitsize fields that
 * obj_string_stream trusts.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode requires at least 58 bytes and an "AC" magic. */
  if (size < 58)
    return 0;

  /* ---- Route A: anchor on the recorded PoC exactly like the reference
     harness (bytes -> dwg_decode via chain=data,size=size). ---- */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      /* Only drive R13..R2010 dialects here; skip pre-R13 so we never
         enter decode_preR13 teardown (unrelated double-free / UAF). */
      {
        char magic[8];
        Dwg_Version_Type v;
        memcpy (magic, data, 6);
        magic[6] = '\0';
        v = dwg_version_hdr_type (magic);
        if (v >= R_13)
          {
            if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
              {
                dwg_free (&dwg);
                return 0;
              }
            dwg_free (&dwg);
          }
      }
    }

  /* ---- Route B (new): force the R2007 dialect so dwg_decode dispatches to
     decode_R2007, exercising obj_string_stream (H3). We copy the fuzz bytes
     into a fresh heap buffer and overwrite the 6-byte version magic with
     "AC1021" (R_2007). The rest of the bytes - the section page headers,
     object MS size and RL bitsize fields that obj_string_stream relies on -
     are left for the fuzzer to mutate. ---- */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    unsigned char *copy;
    Dwg_Version_Type v2;

    copy = (unsigned char *)malloc (size);
    if (!copy)
      return 0;
    memcpy (copy, data, size);

    /* Rewrite the version magic to R2007. */
    memcpy (copy, "AC1021", 6);

    /* Sanity: confirm the library agrees this is R2007 before driving it,
       so we only ever enter the R2007 object/string-stream path and never
       the pre-R13 teardown. */
    {
      char magic2[8];
      memcpy (magic2, copy, 6);
      magic2[6] = '\0';
      v2 = dwg_version_hdr_type (magic2);
    }

    if (v2 == R_2007)
      {
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = copy;
        dat2.size = size;
        dat2.version = R_2007;
        dat2.from_version = R_2007;

        if (dwg_decode (&dat2, &dwg2) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg2);
            free (copy);
            return 0;
          }
        dwg_free (&dwg2);
      }

    free (copy);
  }

  return 0;
}