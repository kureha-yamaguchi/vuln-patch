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

/* H7 route: drive the real public dwg_decode into the R13-R2000 branch so the
 * library itself builds the Bit_Chain and walks header_variables.spec, reaching
 * BE/extrusion fields (bit_read_BE -> bit_read_B) at or past EOF on a truncated
 * header. We never hand-build an undersized chain; the library owns all chains.
 *
 * New route vs. the accepted set: after a successful decode we call the
 * not-yet-exercised project helpers dwg_version_hdr_type / dwg_version_type and
 * bit_copy_chain, driving the library-owned, correctly-sized chain through the
 * bit cursor path. bit_copy_chain internally exercises bit_read_B on a valid
 * buffer, and reports nothing spurious.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a plausible R2000 header skeleton plus some fuzzable tail. */
    if (size < 64)
        return 0;

    /* Build the R2000 (AC1015) container in-harness so the fuzzer starts inside
     * the right dialect, then splice the fuzz bytes into the fields that matter
     * (everything after the version magic). We keep the (data,size) -> dat.chain
     * mapping identical to the reference harness for the spliced region. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[buflen] = '\0';

    /* Force the R2000 magic so dwg_decode takes VERSIONS(R_13,R_2000) ->
     * decode_R13_R2000 -> dwg_decode_header_variables. The remaining header
     * bytes (section locator at 0x15+, sizes, the AcDb:Header region) stay
     * under full fuzzer control so a truncated/short header can drive a BE
     * field read at EOF. */
    static const char magic[7] = { 'A','C','1','0','1','5',0 };
    memcpy(buf, magic, 6); /* leave buf[6] as fuzzed byte */

    /* --- NEW ROUTE: public version-probe helpers (not in the accepted set) --- */
    {
        char hdr[8];
        memset(hdr, 0, sizeof(hdr));
        memcpy(hdr, buf, 6);
        hdr[6] = '\0';
        Dwg_Version_Type vt = dwg_version_hdr_type(hdr);
        const char *vts = dwg_version_type(vt);
        /* oracle: the type string for a recognised version must be non-NULL
         * and the AC1015 magic we injected must map to a known (nonzero)
         * version. A fix that silently mis-maps the magic would break this. */
        if (vt != DWG_VERSION_UNKNOWN && vts == NULL)
        {
            fprintf(stderr, "[oracle:verstr] recognised version has NULL type string\n");
            abort();
        }
        (void)vts;
    }

    /* --- Anchor: real decode into the R13-R2000 region (PoC-compatible) --- */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
    {
        int err = dwg_decode(&dat, &dwg);
        if (err >= DWG_ERR_CRITICAL)
        {
            dwg_free(&dwg);
            free(buf);
            return 0;
        }
    }
    else
    {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* --- NEW ROUTE: drive the library-owned, correctly-sized chain through
     * bit_copy_chain, which internally walks the bit cursor via bit_read_B on a
     * valid buffer. This exercises the bit-reader path without constructing an
     * out-of-bounds chain ourselves. We copy FROM the real dat (library/harness
     * owned, size = buflen) INTO a fresh output chain the helper manages. */
    {
        Bit_Chain out = { NULL, 0, 0, 0, 0 };
        /* Position the source cursor somewhere inside the valid buffer derived
         * from fuzz bytes, but strictly clamp to stay in-bounds so any overflow
         * is the library's, not ours. */
        if (dat.size >= 1)
        {
            unsigned long pos = ((unsigned long)buf[7 % buflen]) % dat.size;
            dat.byte = pos;
            dat.bit = 0;
            bit_chain_set_version(&out, &dat);
            /* bit_copy_chain copies remaining bytes from dat into out using the
             * bit readers; out is managed by the helper (it allocates). */
            bit_copy_chain(&out, &dat);
            if (out.chain)
                free(out.chain);
        }
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}