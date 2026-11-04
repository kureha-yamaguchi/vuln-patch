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
 * H5 harness: dwg_decode_header_variables reached through the R14 (AC1014)
 * and R13 (AC1012) version branches of header_variables.spec, instead of the
 * PoC's AC1015 (R2000).  Same root cause: the per-bit readers (bit_read_B et
 * al.) only check dat->byte against dat->size with a guard that lets
 * byte == size through, and nothing checks against the AcDb:Header section end.
 *
 * NEW ROUTE: this harness patches the magic in the carved container to
 * AC1014 / AC1012 so decode_R13_R2000 takes the R14/R13 spec branch (a
 * different field sequence, no R2000-only fields), driving bit_read_B along
 * a path the R2000 fix did not harden.
 *
 * We build the container IN the harness: copy the fuzz bytes, overwrite the
 * 6-byte magic so the library selects the R13/R14 dialect, and leave the rest
 * (header.spec bytes, numsections, locator records, header-var bits) under
 * the fuzzer's control so it can shape section[0] address/size to point near
 * EOF and vary the bit-coded field prefixes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects anything < 58 bytes; need room for magic + header
     * + locator records anyway. */
    if (size < 64)
        return 0;

    /* First carved byte picks the target dialect: R14 (AC1014) or R13 (AC1012).
     * Give libFuzzer both branches; do not clamp to one. */
    uint8_t sel = data[0];

    /* Make our own, mutable copy of the whole buffer so we can splice the
     * magic without touching the fuzzer-owned memory. +1 for safe NUL. */
    unsigned char *buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Overwrite the 6-byte version magic to select the R13/R14 spec branch.
     * dwg_version_hdr_type maps "AC1014" -> R_14, "AC1012" -> R_13.
     * Everything after offset 6 (the \0 marker at 6, header.spec from 0x06,
     * numsections RL at 0x15, the locator records, and the header-var bits)
     * stays as the fuzzer produced it. */
    if (sel & 1)
        memcpy (buf, "AC1014", 6);   /* R14 */
    else
        memcpy (buf, "AC1012", 6);   /* R13 */

    /* Sanity: confirm the library agrees this magic selects a pre-R2000
     * dialect, otherwise skip (keeps us from reporting false routes). */
    {
        char magic[8];
        memcpy (magic, buf, 6);
        magic[6] = '\0';
        Dwg_Version_Type v = dwg_version_hdr_type (magic);
        if (v == R_INVALID)
          {
            free (buf);
            return 0;
          }
    }

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));

    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Drive the full decode: dwg_decode -> decode_R13_R2000 (AC1014/AC1012)
     * -> dwg_decode_header_variables -> bit_read_B, via the R13/R14 spec
     * branch rather than the R2000 branch the original PoC exercised. */
    (void) dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
    free (buf);
    return 0;
}