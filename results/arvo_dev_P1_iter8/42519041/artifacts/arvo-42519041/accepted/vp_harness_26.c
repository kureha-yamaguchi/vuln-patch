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

/* Public encode entry (declared in encode.h / dwg.h): */
EXPORT int dwg_encode (Dwg_Data *restrict dwg, Bit_Chain *restrict dat);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode requires at least 58 bytes and an "AC" magic. */
    if (size < 64)
        return 0;

    /* Build the container IN THE HARNESS so the fuzzer starts inside the
     * right dialect (R13-R2000 plain layout), and so we never fall into the
     * preR13 decode/teardown path (an unrelated double-free bug lives there).
     *
     * We force a known R13-R2000 version magic at offset 0 and splice the
     * fuzz bytes behind it. The PoC itself starts "AC1015..." so for the
     * seed this preserves the original bytes-to-API mapping; mutations keep
     * the magic fixed and vary everything after it (the header-vars region).
     */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Pin to a valid R13-R2000 magic so dwg_decode dispatches to
     * decode_R13_R2000 (never PRE(R_13) / decode_preR13).
     * AC1015 == R_2000, the same branch the PoC exercises. */
    buf[0] = 'A'; buf[1] = 'C';
    buf[2] = '1'; buf[3] = '0'; buf[4] = '1'; buf[5] = '5';
    buf[6] = 0x00;

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* ---- Route-in: decode the PoC-shaped input through the real API.
     * This drives bit_read_B / dwg_decode_header_variables on the
     * R13-R2000 path first (the anchor). On the FIXED build this returns
     * cleanly; on the vulnerable build it may crash exactly as recorded,
     * which is fine for the anchor. */
    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
    {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* ---- NEW ROUTE: encode path (H9).
     * Force the minimal/broken-DXF branch in dwg_encode_header_variables
     * by clearing HANDSEED and the BLOCK_RECORD fields. This makes the
     * encode-side header_variables.spec walk run with an undersized /
     * garbage header_vars state, feeding the SAME unchecked bit_* helpers
     * (the mirror of the faulting decode path). The fuzzer owns the
     * mutated header_vars via the decoded input, so we do NOT clamp. */
    dwg.header_vars.HANDSEED = NULL;              /* force minimal-DXF branch */
    dwg.header_vars.BLOCK_RECORD_MSPACE = NULL;   /* undersized state */
    dwg.header_vars.BLOCK_RECORD_PSPACE = NULL;

    /* Re-encode into a fresh output chain. dwg_encode -> ... ->
     * dwg_encode_header_variables, a path the R13-R2000 decode fix never
     * touched. We let the library pick the output version from dwg. */
    Bit_Chain out_dat;
    memset(&out_dat, 0, sizeof(out_dat));
    bit_chain_set_version(&out_dat, &dat);
    /* dwg_encode allocates out_dat.chain itself. */

    (void)dwg_encode(&dwg, &out_dat);

    /* ---- Metamorphic oracle (optional, no sanitizer does this):
     * if encode produced output, the version it wrote must match the
     * version we asked it to produce. A mismatch means the encode path
     * silently diverged from the requested dialect — a wrong-output bug
     * that never crashes. Guard on actual output to avoid false positives
     * on inputs the encoder rejected. */
    if (out_dat.chain && out_dat.size >= 6)
    {
        if (out_dat.version != dwg.header.version
            && dwg.header.version != 0
            && out_dat.version != 0)
        {
            fprintf(stderr,
                    "[oracle:encode-version] requested %d but out_dat.version %d\n",
                    (int)dwg.header.version, (int)out_dat.version);
            abort();
        }
    }

    if (out_dat.chain)
        free(out_dat.chain);
    dwg_free(&dwg);
    free(buf);
    return 0;
}