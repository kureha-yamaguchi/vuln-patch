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

/* Build a preR13 (AC1010 / R_11) container in the harness and splice the
 * fuzz bytes into the header-variable handle fields that feed
 * decode_preR13 -> dwg_add_Document -> dwg_add_handleref -> dwg_new_ref,
 * i.e. the object_ref / header-var aliasing region (H5). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Minimum so the magic + a few header bytes exist. */
    if (size < 8)
        return 0;

    /* The library detects format on chain[0]=='A' && chain[1]=='C'.
     * We force the preR13 dialect by emitting the 'AC1010' magic and then
     * append the fuzzer-owned tail which carries the handle sentinels
     * (0xffffffff) that drive the header-variable handref parsing. */
    static const char magic[6] = { 'A', 'C', '1', '0', '1', '0' };

    /* Reserve the first 6 bytes of our crafted buffer for the fixed magic,
     * and splice the fuzz input after it. We deliberately leave the handle
     * fields controlled by the fuzzer (unclamped) so the 0xffffffff-style
     * sentinels can register duplicate refs. */
    size_t buflen = sizeof (magic) + size;
    unsigned char *buf = (unsigned char *) malloc (buflen + 1);
    if (!buf)
        return 0;
    memcpy (buf, magic, sizeof (magic));
    memcpy (buf + sizeof (magic), data, size);
    buf[buflen] = '\0';

    /* ---- Route 1: decode the crafted preR13 buffer (anchor path). ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = buf;
        dat.size = buflen;

        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* NEW ROUTE: before the final dwg_free, drive the decoded
             * state through dwg_encode, which re-walks header vars and
             * object_ref (a path the generic target does not take before
             * free in the preR13 branch). This exercises a different
             * traversal of the aliased handrefs prior to cleanup. */
            Bit_Chain out = { NULL, 0, 0, 0, 0 };
            bit_chain_set_version (&out, &dat);
            out.version = dwg.header.version;
            out.from_version = dwg.header.from_version;
            (void) dwg_encode (&dwg, &out);
            if (out.chain)
                bit_chain_free (&out);
          }
        /* Final cleanup: this is the crash-region call (H5 cleanup path). */
        dwg_free (&dwg);
    }

    /* ---- Route 2: decode a SECOND independent instance from the SAME
     * crafted buffer, then free it immediately. This re-enters
     * decode_preR13 and the object_ref/header-var population a second
     * time on a fresh Dwg_Data, testing re-entrant/repeated decode+free
     * ownership of the duplicated handrefs along a distinct call order. */
    {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = buf;
        dat2.size = buflen;

        if (dat2.size > 2 && dat2.chain[0] == 'A' && dat2.chain[1] == 'C')
          {
            (void) dwg_decode (&dat2, &dwg2);
            dwg_free (&dwg2);
          }
    }

    free (buf);
    return 0;
}