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

/* Post-R13 DWG version magics. The pre-R13 PoC uses "AC1010";
   here we rewrite the magic to force the R13..R2000 branch of dwg_free,
   which frees header variables via dwg_free_header_vars (H2). */
static const char *const r13plus_magics[] = {
    "AC1012", /* R13  */
    "AC1014", /* R14  */
    "AC1015", /* R2000 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Need at least the 6-byte magic plus a little payload. */
    if (size < 8)
        return 0;

    /* Carve the dialect selector from the first fuzz byte so the fuzzer
       can walk through R13/R14/R2000 branches of dwg_free_header_vars.
       The remaining bytes (including the handle fields the header vars
       parse) stay under full fuzzer control. */
    unsigned sel = data[0] % (sizeof (r13plus_magics) / sizeof (r13plus_magics[0]));

    /* Build an in-memory buffer whose first 6 bytes are an R13+ magic and
       whose remainder is the raw fuzz payload. This starts the decoder
       inside the post-R13 dialect instead of making it discover it. */
    unsigned char *buf = (unsigned char *) malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Splice the forced magic over the first 6 bytes. The byte at index 6
       onward (section locator, header vars, handle fields such as the
       0xffffffff pattern from the PoC) remains fuzzer-owned. */
    memcpy (buf, r13plus_magics[sel], 6);

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Decode via the real public API. Only proceed on non-critical error so
       dwg state is populated (object_ref table + header_vars handles) the
       way dwg_free expects for the R13+ branch. */
    int err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: before the anchored free, drive the same decoded state
       through dwg_encode to a chosen output version. This re-walks the
       header variable / object_ref structures through a different code
       path (not touched by the pre-R13 free fix) and may itself register
       or duplicate handlerefs, feeding the R13+ free path a richer state. */
    {
        Bit_Chain out_dat;
        memset (&out_dat, 0, sizeof (out_dat));
        out_dat.version = dwg.header.version;
        out_dat.from_version = dwg.header.from_version;
        /* Pick an output version from a fuzz byte to vary the encode path. */
        switch (data[1] % 3)
          {
          case 0: out_dat.version = R_13; break;
          case 1: out_dat.version = R_14; break;
          case 2: out_dat.version = R_2000; break;
          }
        /* dwg_encode allocates out_dat.chain; guard so we only free what we own. */
        (void) dwg_encode (&dwg, &out_dat);
        if (out_dat.chain)
          {
            free (out_dat.chain);
            out_dat.chain = NULL;
          }
    }

    /* ANCHOR: free the decoded dwg. For R13+ this takes the
       dwg_free_header_vars branch (H2), the sibling of the pre-R13 site
       the PoC hit. If header-variable handlerefs alias entries in
       dwg->object_ref here too, the same double-free surfaces on this
       untouched path. */
    dwg_free (&dwg);

    free (buf);
    return 0;
}