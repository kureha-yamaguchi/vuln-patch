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
 * H9: dwg_encode_header_variables, reached via dwg_encode (the decode-then-encode
 * round trip).
 *
 * Route (new vs. the accepted set, which only decodes):
 *   dwg_decode (truncated R2000/AC1015 header section) -> dwg_encode ->
 *   dwg_encode_header_variables
 *
 * The decode may stop half way through the header vars (the known overread
 * tolerated under DWG_ERR_CRITICAL), leaving dwg->header_vars partially
 * populated. dwg_encode then walks the SAME header_variables.spec on re-encode,
 * trusting every field (handles/strings) was consistently filled in. We drive
 * the fuzz bytes unchanged into dwg_decode (same mapping as the reference
 * harness), then call dwg_encode -- a project entry point not used by the
 * accepted set.
 *
 * We keep the PoC byte-to-API mapping (the whole buffer is the DWG file), but
 * we also stamp the AC1015 magic into the container so the fuzzer starts inside
 * the right dialect regardless of mutation of the leading bytes. The remaining
 * bytes (including the numsections RL at 0x15 and the section locator records)
 * are left fully under fuzzer control.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* dwg_decode rejects anything smaller than 58 bytes outright. */
    if (size < 64)
        return 0;

    /* Work on a private copy so we can stamp the version magic without
       touching the fuzzer-owned buffer. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force the R2000 (AC1015) dialect so decode_R13_R2000 ->
       dwg_decode_header_variables is taken no matter how the leading
       bytes mutate. The rest of the container (locator records at 0x15+,
       section addresses/sizes, bit-coded field prefixes) stays carved
       straight from the fuzz input. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '5';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL) {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* New route: re-encode the (possibly partially decoded) Dwg_Data.
       dwg_encode walks header_variables.spec on the encode side via
       dwg_encode_header_variables, feeding it the stale/partial struct. */
    Bit_Chain out = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version(&out, &dat);
    /* target the same dialect we decoded */
    out.version = R_2000;
    out.from_version = dwg.header.from_version;

    (void)dwg_encode(&dwg, &out);

    if (out.chain)
        free(out.chain);
    dwg_free(&dwg);
    free(buf);
    return 0;
}