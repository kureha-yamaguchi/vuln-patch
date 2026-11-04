#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#include "out_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* R13+ version magics for H2: dwg_free_header_vars path */
static const char *const r13plus_magics[] = {
  "AC1012", /* R13  */
  "AC1014", /* R14  */
  "AC1015", /* R2000 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* ---- ANCHOR: reproduce the reference harness byte-to-API mapping exactly.
     The recorded PoC ("AC1010 ....") must flow into dwg_decode unchanged so
     the pre-R13 path still fires and seeds the fuzzer meaningfully. ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          /* fall through to the explore branch below */
        }
      else
        {
          /* drive into dwg_free along the decoded dialect's branch */
          dwg_free (&dwg);
        }
    }

  /* ---- EXPLORE (H2): force the R13..R2000 branch of dwg_free, which frees
     header variable handles via dwg_free_header_vars. We splice an R13+ magic
     over the first 6 bytes of a mutable copy so the decoder takes the post-R13
     dialect, while leaving every header-variable/handle field under the
     fuzzer's control (no clamping). This exercises the sibling free site that
     the pre-R13 spec fix may not have touched. ---- */
  if (size < 8)
    return 0;

  {
    /* pick which R13+ dialect from a fuzz byte so all variants get coverage */
    const char *magic =
        r13plus_magics[data[size - 1] % (sizeof (r13plus_magics)
                                         / sizeof (r13plus_magics[0]))];

    unsigned char *copy = (unsigned char *)malloc (size);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    /* Overwrite the 6-byte version magic to select the R13+ decode path.
       Everything after byte 6 (section locator, header vars, handle fields,
       the 0xffffffff-style handle bytes) stays raw fuzz data. */
    memcpy (copy, magic, 6);

    {
      Dwg_Data dwg2;
      Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
      memset (&dwg2, 0, sizeof (dwg2));
      dat2.chain = copy;
      dat2.size = size;
      dat2.byte = 0;
      dat2.bit = 0;

      /* Regardless of decode success/failure, drive dwg_free so the R13+
         branch (dwg_free_header_vars + object_ref table free) runs and any
         aliased handleref double-free surfaces. */
      (void)dwg_decode (&dat2, &dwg2);
      dwg_free (&dwg2);
    }

    free (copy);
  }

  return 0;
}