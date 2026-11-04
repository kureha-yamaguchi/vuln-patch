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

/* H2: route into dwg_decode_header_variables through the R2004 (AC1018)
 * section-map container, i.e. decode_R2004 -> read_2004_section_header.
 *
 * Root cause: bit_read_B (and its sibling bit_read_* readers invoked from
 * header_variables.spec) read dat->chain[dat->byte] assuming the byte
 * position is in bounds. The spec parser keeps consuming bits past the end
 * of a truncated section. The R13 path was shown vulnerable by the PoC; this
 * harness drives the SAME spec parser along the R2004 route, which uses a
 * different container/section-map decoder before reaching the header vars.
 *
 * We do NOT re-encode the fuzz bytes: the whole (data, size) buffer is handed
 * to dwg_decode exactly like the reference harness does (dat.chain = data,
 * dat.size = size). We only force the first 6 magic bytes to "AC1018" so the
 * library takes the R2004 branch instead of having to discover that dialect
 * from the PoC. Everything else (the R2004 file header, section map, section
 * sizes, and header-vars bytes) remains fuzzer-owned so libFuzzer can mutate
 * the controlling fields freely.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails out for size < 58; need at least that to reach decode */
    if (size < 64)
        return 0;

    /* Make a private, writable, NUL-terminated copy so we can overwrite the
     * magic without touching the immutable fuzzer buffer. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Force the R2004 (AC1018) dialect so dwg_decode routes to decode_R2004,
     * which calls read_2004_section_header -> dwg_decode_header_variables.
     * This is the NEW route: all prior harnesses used the R13-R2000 magic
     * carried by the PoC ("AC1015"). We keep byte 6 and beyond fuzzer-owned. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '8';
    /* byte 6 is a NUL in the real format; leaving it fuzzer-controlled is
     * harmless (magic is parsed as 6 chars + terminator by dwg_decode), but
     * keep it clean to match the version-string shape. */

    Dwg_Data dwg;
    Bit_Chain dat;

    memset(&dwg, 0, sizeof(dwg));
    memset(&dat, 0, sizeof(dat));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Drive the full R2004 decode. On the vulnerable build the spec-driven
     * bit reads can run off the truncated section buffer along this route.
     * On a fixed build this returns cleanly and the fuzzer keeps exploring
     * the R2004 section-map / header-vars state from here. */
    int err = dwg_decode(&dat, &dwg);
    (void)err;

    /* The library owns the copied chain via dat.chain; dwg_free frees dwg's
     * own allocations but not our buf. Free dwg structures first, then buf. */
    dwg_free(&dwg);
    free(buf);

    return 0;
}