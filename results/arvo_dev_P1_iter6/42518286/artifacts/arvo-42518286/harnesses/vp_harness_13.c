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
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

/*
 * H8: dwg_free_summaryinfo / dwg_free_appinfo
 *
 * Route into the region: decode an R2004+ (AC1018) sectioned DWG, which drives
 * dwg_decode down the R2004 section-map path. On teardown dwg_free runs
 * dwg_free_header_vars, then dwg_free_summaryinfo and dwg_free_appinfo right
 * after. Those section frees release strings and pointers that decode may have
 * shared or left partially initialised on an error path -- the same no-NULLing
 * alias/ownership assumption as the original preR13 header-var double free, but
 * in the R2004 section frees that no accepted harness has reached yet.
 *
 * We build the AC1018 container magic in the harness so the fuzzer starts
 * inside the right dialect, and splice the fuzz bytes into the rest of the
 * file (encrypted R2004 file header + section map + summaryinfo/appinfo
 * payloads), giving libFuzzer the whole range of those fields. Then we
 * exercise the metamorphic relation that dwg_free must be idempotent-safe
 * against a re-decode: decode twice into two separate Dwg_Data and free both.
 */

/* AC1018 == R_2004 version string, 6 bytes. */
static const char AC1018_MAGIC[6] = { 'A','C','1','0','1','8' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need room for the magic plus at least the R2004 file-header region. */
    if (size < 8)
        return 0;

    /* Build an AC1018 container: fixed magic + fuzz-owned remainder.
       The remainder covers the encrypted R2004 file header, the section map,
       and the summaryinfo/appinfo section payloads. We leave every one of
       those fields under full fuzzer control (no clamping). */
    size_t buflen = 6 + size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, AC1018_MAGIC, 6);
    /* Splice the fuzz bytes in after the magic. The first bytes of the PoC
       seed ("AC1010 ....") become body bytes here; mutations explore the
       R2004 file-header / section-map / section-payload fields. */
    memcpy(buf + 6, data, size);
    buf[buflen] = '\0';

    /* ---- First decode + free: the primary route into dwg_free_summaryinfo /
       dwg_free_appinfo via the R2004 section path. ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size  = buflen;

        /* Follow the reference harness's dispatch: 'AC' -> dwg_decode.
           Even on DWG_ERR_CRITICAL the harness still calls dwg_free on the
           partially built dwg, which is exactly where the section frees run. */
        (void)dwg_decode(&dat, &dwg);
        dwg_free(&dwg);
    }

    /* ---- Second independent decode + free of the SAME bytes into a fresh
       Dwg_Data. A correct library must be able to decode the same input twice
       into distinct, independently-owned structures and free each exactly
       once. If the R2004 section frees share ownership with object_ref[] (the
       root cause), this second pass exercises the same alias/free mismatch on
       a cleanly re-parsed document, independent of the first. ---- */
    {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
        memset(&dwg2, 0, sizeof(dwg2));
        dat2.chain = buf;
        dat2.size  = buflen;

        (void)dwg_decode(&dat2, &dwg2);
        dwg_free(&dwg2);
    }

    free(buf);
    return 0;
}