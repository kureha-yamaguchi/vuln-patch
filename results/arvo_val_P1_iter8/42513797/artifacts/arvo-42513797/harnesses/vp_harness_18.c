#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H5: SaveDescription.
 *
 * Route into the crash region: open the fuzzed ICC profile straight from
 * memory (exactly the reference harness's byte-to-API mapping: the whole
 * (data,size) buffer is the profile, no prefix, no re-encoding), then drive
 * the parsed profile through the save path via cmsSaveProfileToMem.
 *
 * The anchored crash site is reached inside SaveTags -> Type_ProfileSequenceId_Write
 * -> WritePositionTable -> WriteSeqID -> SaveDescription, where WriteSeqID
 * indexes Seq->seq[n].Description (an MLU pointer) for n in [0, Seq->n).  A
 * profile whose ProfileSequenceId count field exceeds the allocated seq[]
 * array drives the out-of-bounds read; SaveDescription then dereferences the
 * resulting bogus MLU pointer.
 *
 * This harness differs from the file/stream-based accepted harnesses by using
 * cmsOpenProfileFromMem + cmsSaveProfileToMem (the in-memory save path into
 * cmsSaveProfileToIOhandler -> SaveTags), with no FILE* ownership hazards.
 */

static void quiet_log(cmsContext ContextID, cmsUInt32Number ErrorCode,
                      const char* Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(quiet_log);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping for the PoC: the
       entire input buffer is the ICC profile, passed verbatim. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of tags the way the reference harness does, so the
       same parsed state is exercised before the save. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* New route into the crash region: in-memory save path.
       Pass #1: ask only for the required size (MemPtr == NULL). This already
       runs _cmsWriteHeader + SaveTags -> ... -> WriteSeqID -> SaveDescription
       on the NULL IO handler, re-serializing the ProfileSequenceId tag. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
        needed < (64u * 1024u * 1024u)) {

        void* mem = malloc(needed);
        if (mem) {
            cmsUInt32Number out = needed;
            /* Pass #2: actually serialize into the buffer, driving SaveTags a
               second time through the real IO handler. */
            cmsSaveProfileToMem(hProfile, mem, &out);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}