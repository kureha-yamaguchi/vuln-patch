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

/* R13+ version magics so dwg_free takes the dwg_free_header_vars branch */
static const char *const r13plus_magics[] = {
    "AC1012", /* R_13 */
    "AC1014", /* R_14 */
    "AC1015", /* R_2000 */
    "AC1018", /* R_2004 */
    "AC1021", /* R_2007 */
    "AC1024", /* R_2010 */
    "AC1027", /* R_2013 */
    "AC1032", /* R_2018 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *buf;

    /* Need at least the 6-byte magic plus a selector byte. */
    if (size < 8)
        return 0;

    /* We own our copy so we may rewrite the version magic in place. */
    buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Carve the controlling field: which R13+ dialect to force.
       Give the fuzzer the full range; the handle/offset fields in the
       rest of the buffer (the 0xffffffff-style values from the PoC) stay
       owned by the fuzzer so it can drive the header-var alias pattern. */
    {
        unsigned sel = buf[6];
        const char *magic =
            r13plus_magics[sel % (sizeof (r13plus_magics)
                                  / sizeof (r13plus_magics[0]))];
        /* Splice the R13+ version magic so decode populates header_vars
           and object_ref for the >= R_13 branch, then dwg_free routes
           into dwg_free_header_vars (H2) instead of the preR13 site. */
        memcpy (buf, magic, 6);
    }

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Same byte-to-API mapping as the reference harness: feed the whole
       buffer to dwg_decode. Only the version magic differs, which is the
       whole point of this variant. */
    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            free (buf);
            return 0;
          }
      }
    else
      {
        free (buf);
        return 0;
      }

    /* Explore a route the reference harness and prior harnesses do not take:
       re-encode the decoded R13+ model (new work through dwg_encode on the
       header_vars-populated model), which re-walks the header handle fields
       that alias object_ref. On the fixed build this just exercises the
       R13+ path; on a build where the H2 alias ownership assumption is
       unchecked this can surface the parallel double-free. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        memset (&out_dat, 0, sizeof (out_dat));
        bit_chain_set_version (&out_dat, &dat);
        out_dat.version = dwg.header.version;
        out_dat.from_version = dwg.header.from_version;
        (void)dwg_encode (&dwg, &out_dat);
        if (out_dat.chain)
            bit_chain_free (&out_dat);
    }

    /* Teardown: routes into dwg_free_header_vars because version >= R_13. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}