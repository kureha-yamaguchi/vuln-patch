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

/* H1: dwg_decode_header_variables keeps reading bits via bit_read_B and
 * friends from the section buffer without re-validating dat->byte against
 * dat->size. We drive the SAME spec directly on an in-memory Bit_Chain
 * whose size we carve from the fuzz input, so the header-vars stream can be
 * made shorter than the spec needs along a route that bypasses
 * decode_R13_R2000 entirely. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least: 2 control bytes + some payload. */
    if (size < 4)
        return 0;

    /* Carve a controlling "section size" from the first two bytes.
     * This is the attacker-controlled value that violates the assumption:
     * the spec will read more fields than fit in `claimed`. Give the fuzzer
     * the whole range (no clamp to a safe value). */
    uint32_t claimed = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    /* Pick a version dialect from byte[2] among R_13..R_2000 so the
     * header_variables.spec takes the same conditional branches as the PoC
     * dialect. We steer via dwg_version_hdr_type using a crafted magic. */
    static const char *const magics[] = {
        "AC1012", /* R_13   */
        "AC1014", /* R_14   */
        "AC1015", /* R_2000 */
    };
    unsigned midx = data[2] % 3u;

    /* Payload: the header-variables bitstream itself. Fuzzer owns these. */
    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* The buffer we hand the decoder. We make its reported size the SMALLER
     * of (what the fuzzer claimed) and (what we actually copied), so that
     * when `claimed` is tiny the spec runs off the end of a legitimately
     * short buffer, and when `claimed` is huge dat->size exceeds the real
     * allocation only if we lie about it -- so we never lie: size is capped
     * at the real allocation to keep ASan reports attributable to the
     * library's own unbounded reads, not to our setup. */
    size_t buflen = payload_len;
    if (claimed < buflen)
        buflen = claimed;      /* shorter section than the stream -> early end */
    if (buflen == 0)
        buflen = 1;            /* bit_read_B needs at least one byte present */
    if (buflen > payload_len)
        buflen = payload_len;

    unsigned char *chain = (unsigned char *)malloc(buflen);
    if (!chain)
        return 0;
    memcpy(chain, payload, buflen);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    /* Establish the dialect exactly as dwg_decode would. */
    dwg.header.from_version = dwg_version_hdr_type(magics[midx]);
    if (!dwg.header.from_version)
    {
        free(chain);
        return 0;
    }
    dwg.header.version = dwg.header.from_version;

    /* object_map is used by resolve/add paths; header-vars reads handles.
     * Provide a small one so any incidental hash use is safe. */
    dwg.object_map = hash_new(1024);
    dwg.dirty_refs = 1;

    Bit_Chain dat;
    memset(&dat, 0, sizeof(dat));
    dat.chain = chain;
    dat.size = buflen;                 /* the explicit, carved bound */
    dat.byte = 0;
    dat.bit = 0;
    dat.from_version = dwg.header.from_version;
    dat.version = dwg.header.version;
    dat.opts = 0;

    /* hdl_dat and str_dat alias the same buffer for R13..R2000. */
    Bit_Chain hdl_dat = dat;
    Bit_Chain str_dat = dat;

    /* Drive the touched function directly. On the vulnerable build the
     * unbounded bit reads overflow this short buffer; on the fixed build
     * the per-read bound check should stop at dat->size. */
    int error = dwg_decode_header_variables(&dat, &hdl_dat, &str_dat, &dwg);

    /* Metamorphic / invariant oracle: a correct bounded decoder must never
     * leave the read cursor past the end of the buffer. If it did and the
     * fix merely suppressed the ASan symptom without fixing the cursor,
     * this still catches it. Only assert on a non-critical outcome, so we
     * don't flag inputs the library legitimately rejected. */
    if (error < DWG_ERR_CRITICAL)
    {
        if (dat.byte > dat.size)
        {
            fprintf(stderr,
                    "[oracle:hdrvars-cursor] dat->byte=%lu exceeds dat->size=%lu "
                    "after successful header-variables decode\n",
                    (unsigned long)dat.byte, (unsigned long)dat.size);
            abort();
        }
    }

    free(chain);
    /* dwg owns object_map and any header_vars allocations: let dwg_free
     * release them, since the library still owns them. */
    dwg_free(&dwg);
    return 0;
}