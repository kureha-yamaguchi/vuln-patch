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

/* This harness opens a route into decode_R13_R2000 / dwg_decode_header_variables
 * that the accepted set does not walk:
 *   - it calls dwg_version_hdr_type() and dwg_version_type() directly (uncovered
 *     project entry points no accepted harness calls),
 *   - it decodes the SAME input bytes TWICE into two independent Dwg_Data, each
 *     with its own copy of the chain buffer, and applies a metamorphic
 *     determinism oracle on the parsed header fields.
 *
 * Root cause under study: bit_read_B / bit_read_RC etc. in the R13-R2000 header
 * path read past the end of dat->chain because section addresses/sizes and the
 * bit cursor are advanced without bounds being re-validated. A deterministic
 * decoder must produce identical header_vars-independent header metadata for
 * identical bytes; any divergence signals state that leaked across the shared
 * buffer / global loglevel, which is exactly the kind of assumption the overflow
 * path relies on.
 */

static int decode_copy (const uint8_t *data, size_t size, Dwg_Data *dwg)
{
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    unsigned char *copy;
    int rc;

    copy = (unsigned char *)malloc (size ? size : 1);
    if (!copy)
        return DWG_ERR_OUTOFMEM;
    if (size)
        memcpy (copy, data, size);

    dat.chain = copy;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    memset (dwg, 0, sizeof (*dwg));

    /* exercise the public version-detection entry points directly, from the
     * same magic the decoder will read */
    if (size >= 7)
      {
        char magic[8];
        Dwg_Version_Type v;
        const char *name;
        memcpy (magic, copy, 6);
        magic[6] = '\0';
        v = dwg_version_hdr_type (magic);   /* uncovered */
        name = dwg_version_type (v);        /* uncovered */
        (void)name;
      }

    rc = dwg_decode (&dat, dwg);

    free (copy);
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Dwg_Data dwg1, dwg2;
    int rc1, rc2;

    /* keep the reference harness's DWG gate: only drive DWG magic bytes */
    if (size < 58)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    rc1 = decode_copy (data, size, &dwg1);

    if (rc1 >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg1);
        return 0;
      }

    /* Re-entrant / repeated decode of the SAME bytes into a fresh struct with a
     * fresh buffer copy.  This re-enters decode_R13_R2000 and
     * dwg_decode_header_variables a second time. */
    rc2 = decode_copy (data, size, &dwg2);

    if (rc2 < DWG_ERR_CRITICAL)
      {
        /* Metamorphic determinism oracle: identical bytes must yield identical
         * detected version and section count.  Only check when both succeeded. */
        if (dwg1.header.from_version != dwg2.header.from_version)
          {
            fprintf (stderr,
                     "[oracle:det-version] from_version differs across "
                     "identical decode: %d vs %d\n",
                     (int)dwg1.header.from_version,
                     (int)dwg2.header.from_version);
            abort ();
          }
        if (dwg1.header.numsections != dwg2.header.numsections)
          {
            fprintf (stderr,
                     "[oracle:det-numsections] numsections differs across "
                     "identical decode: %u vs %u\n",
                     (unsigned)dwg1.header.numsections,
                     (unsigned)dwg2.header.numsections);
            abort ();
          }
        dwg_free (&dwg2);
      }
    else
      {
        dwg_free (&dwg2);
      }

    dwg_free (&dwg1);
    return 0;
}