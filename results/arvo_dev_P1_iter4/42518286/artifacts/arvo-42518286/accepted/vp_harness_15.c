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

/*
 * H2: dwg_free_header_vars  (R13+ header-var free path)
 *
 * Anchor: feed the fuzz bytes to dwg_decode exactly as the reference harness
 * does (AC... magic => dwg_decode), then dwg_free.  The PoC (AC1010...) still
 * reaches dwg_free_preR13_header_vars for the recorded crash.
 *
 * Explore: on a copy of the same bytes with the version magic rewritten to an
 * R13+ tag (AC1015 etc.), decode again so dwg_free takes the
 * dwg_free_header_vars else-branch.  This drives the same handle/offset field
 * bytes through the post-R13 header-var alias path, which no accepted harness
 * exercises.
 */

static const char *const r13plus_magics[] = {
  "AC1012", "AC1014", "AC1015", "AC1018", "AC1021", "AC1024", "AC1027", "AC1032"
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: exactly the reference harness byte->API mapping ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* non-critical: free below exercises the header-var branch */
        }
      dwg_free (&dwg);
    }

  /* ---- Explore H2: rewrite version magic to an R13+ tag ---- */
  if (size > 6)
    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      unsigned char *copy;
      const char *magic;
      size_t idx;

      copy = (unsigned char *)malloc (size);
      if (!copy)
        return 0;
      memcpy (copy, data, size);

      /* choose which R13+ dialect from a fuzz byte, give full range */
      idx = data[size - 1] % (sizeof (r13plus_magics) / sizeof (r13plus_magics[0]));
      magic = r13plus_magics[idx];
      memcpy (copy, magic, 6); /* 6-byte version tag selects version >= R_13 */

      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = copy;
      dat2.size = size;

      if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
        {
          /* decoded (or partially): free takes dwg_free_header_vars branch */
        }
      dwg_free (&dwg2);

      free (copy);
    }

  return 0;
}