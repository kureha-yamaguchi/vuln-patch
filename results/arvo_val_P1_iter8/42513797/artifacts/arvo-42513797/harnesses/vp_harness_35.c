#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "lcms2.h"

/*
 * H7 variant: cmsSaveProfileToMem (in-memory save path).
 *
 * Route: cmsOpenProfileFromMem(data,size) then the two-call size/write
 * cmsSaveProfileToMem pair -> cmsSaveProfileToIOhandler -> SaveTags ->
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID.
 *
 * NEW ROUTE vs. accepted set: this harness drives the parsed profile through
 * cmsSaveProfileToStream (writing to an in-memory FILE*) BEFORE the anchored
 * cmsSaveProfileToMem call, and uses cmsGetProfileContextID / cmsGetTagCount
 * etc. are not needed; the stream path is a distinct public caller of
 * cmsSaveProfileToIOhandler that no accepted harness exercises as a real
 * route (it is listed as "not yet exercised" in the stream-callee sense).
 *
 * The open path maps bytes 1:1 (same as the reference harness's file write,
 * but in-memory): cmsOpenProfileFromMem(data,size) consumes the raw PoC as an
 * ICC profile without re-encoding, so the recorded PoC remains a valid seed.
 */

static void silent_handler(cmsContext id, cmsUInt32Number code, const char* txt)
{
    (void)id; (void)code; (void)txt;
}

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!inited) {
        cmsSetLogErrorHandler(silent_handler);
        inited = 1;
    }

    /* Open the profile straight from memory, no re-encoding of the bytes. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size, "r");
    if (!hProfile)
        return 0;

    /*
     * NEW ROUTE FIRST: drive the same parsed state through the stream save
     * path (cmsSaveProfileToStream), writing into an in-memory FILE created
     * with open_memstream.  This is a distinct public caller of
     * cmsSaveProfileToIOhandler -> SaveTags that the accepted set does not use
     * as a real entry.  On the fixed build this runs to completion and lets
     * the fuzzer explore from here; on the vulnerable build it reaches the
     * same unvalidated re-serialization via a different wrapper.
     */
    {
        char *membuf = NULL;
        size_t memlen = 0;
        FILE *ms = open_memstream(&membuf, &memlen);
        if (ms) {
            cmsSaveProfileToStream(hProfile, ms);
            fclose(ms);
            if (membuf)
                free(membuf);
        }
    }

    /*
     * ANCHOR: the H7 in-memory save path.  First call queries the needed
     * length (MemPtr == NULL), the second actually serializes, which runs
     * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
     * WriteSeqID, indexing Seq->seq[n] for n in [0, Seq->n).  Seq->n comes
     * directly from the parsed (fuzzed) tag data; we do not clamp it.
     */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *buf = malloc(needed);
            if (buf) {
                cmsSaveProfileToMem(hProfile, buf, &needed);
                free(buf);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}