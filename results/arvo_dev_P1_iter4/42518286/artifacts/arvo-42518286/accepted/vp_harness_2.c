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

/* Run one decode+free cycle on a buffer, exactly like the reference harness
   does for the DWG branch: raw (chain,size) into a Bit_Chain, dwg_decode,
   then dwg_free. Never free what the library owns; dat.chain here is our
   own allocation, which the library does not take ownership of. */
static void run_one (const unsigned char *buf, size_t sz)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (sz < 3)
        return;
    /* Mirror the reference harness guard: only the DWG path. */
    if (!(buf[0] == 'A' && buf[1] == 'C'))
        return;

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *) buf;
    dat.size  = sz;
    dat.byte  = 0;
    dat.bit   = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        return;
      }
    /* Reach dwg_free along the full-decode path (header_vars + object_ref
       populated). This is the crash frame; for an R13+ version magic it
       takes the dwg_free_header_vars branch (H2). */
    dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    /* ---- Anchor: feed the PoC bytes to the API exactly as the reference
       harness does (raw, no prefix consumed, no re-encoding). This keeps the
       seed PoC valid and reproduces the original preR13 (AC1010) path. ---- */
    run_one ((const unsigned char *) data, size);

    /* ---- Explore H2: force the R13+ branch of dwg_free so
       dwg_free_header_vars is exercised on a header-vars/object_ref alias.
       Build the container in the harness: splice a fixed R13+ version magic
       over the first 6 bytes while letting the fuzzer own everything after,
       including the handle/offset fields that control the alias. ---- */
    {
        /* Rotate through the R13..R2018 magics the fuzzer can also mutate to.
           Pick one deterministically from a fuzz byte so a single input can
           reach different post-R13 dialects across runs. */
        static const char *const magics[] = {
            "AC1012", /* R13 */
            "AC1014", /* R14 */
            "AC1015", /* R2000 */
            "AC1018", /* R2004 */
            "AC1021", /* R2007 */
            "AC1024", /* R2010 */
            "AC1027", /* R2013 */
            "AC1032"  /* R2018 */
        };
        const size_t nmagic = sizeof (magics) / sizeof (magics[0]);
        unsigned char *copy = (unsigned char *) malloc (size + 1);
        if (copy)
          {
            size_t sel = (size_t) data[0] % nmagic;
            memcpy (copy, data, size);
            copy[size] = '\0';
            if (size >= 6)
                memcpy (copy, magics[sel], 6); /* overwrite version magic only */
            run_one (copy, size);
            free (copy);
          }
    }

    return 0;
}