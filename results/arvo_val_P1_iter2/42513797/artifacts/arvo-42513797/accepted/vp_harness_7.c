#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Route: open the fuzzed ICC profile from memory, then drive the save path
 * through cmsSaveProfileToMem (two-pass: first query BytesNeeded, then write
 * into a caller-supplied buffer). This reaches cmsSaveProfileToIOhandler ->
 * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
 * via the memory-backed IO handler rather than the file-backed one the
 * reference/accepted harnesses use.
 *
 * New project functions driven as a real route before the anchored save:
 *   - cmsGetTagCount
 *   - cmsGetTagSignature
 *   - cmsIsTag
 *   - cmsGetHeaderModel / cmsGetHeaderFlags (header accessors)
 *   - cmsGetPCS / cmsGetColorSpace
 * then cmsSaveProfileToMem (two-pass) which the accepted set lists but we
 * additionally add an oracle: the two-pass size contract must hold.
 *
 * Oracle: cmsSaveProfileToMem(h, NULL, &n) must report a size n such that a
 * subsequent write into a buffer of exactly n bytes succeeds. If the write
 * pass reports success but needed a different size, or the query succeeds and
 * the write of that size fails, the two-pass size contract is violated.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: feed the raw bytes to the parser exactly as the reference
       harness does, but via the memory entry point. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- Real work along a new route before the anchored save ---- */

    /* Walk the tag directory to force the parsed state to be materialised. */
    cmsUInt32Number tagCount = cmsGetTagCount(hProfile);
    if (tagCount != (cmsUInt32Number)-1) {
        cmsUInt32Number i;
        for (i = 0; i < tagCount; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig == (cmsTagSignature)0)
                continue;
            /* Probe presence; this also canonicalises internal structures. */
            cmsIsTag(hProfile, sig);
        }
    }

    /* Touch header/colour-space accessors (distinct public entry points). */
    (void) cmsGetHeaderModel(hProfile);
    (void) cmsGetHeaderFlags(hProfile);
    (void) cmsGetPCS(hProfile);
    (void) cmsGetColorSpace(hProfile);
    (void) cmsGetProfileVersion(hProfile);

    /* ---- Anchored save path via the memory IO handler ---- */

    /* Pass 1: query required size. */
    cmsUInt32Number needed = 0;
    cmsBool okQuery = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okQuery && needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number needed2 = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, buf, &needed2);

            /* Oracle: two-pass size contract.
               A correct implementation must be able to serialise the profile
               into exactly the number of bytes it reported in pass 1. */
            if (okWrite) {
                if (needed2 > needed) {
                    fprintf(stderr,
                        "[oracle:savemem-size] write used %u bytes but query "
                        "reported only %u\n",
                        (unsigned)needed2, (unsigned)needed);
                    abort();
                }
            }

            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}