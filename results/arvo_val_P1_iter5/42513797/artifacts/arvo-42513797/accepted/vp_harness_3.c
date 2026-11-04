#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
     * the whole (data, size) buffer is the ICC profile image.
     * The reference harness wrote it to a file and used
     * cmsOpenProfileFromFile; the in-memory equivalent that preserves
     * the identical byte->parser mapping is cmsOpenProfileFromMem. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch tags so the in-memory structures (incl. profileSequenceId /
     * profileSequenceDesc) get materialised, mirroring the reference
     * harness's reads before save. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* Primary route into the region: round-trip save.
     * cmsSaveProfileToMem -> cmsSaveProfileToIOhandler -> SaveTags ->
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID,
     * which walks Seq->seq[n] for n < Seq->n without checking that n
     * entries were actually allocated during the read. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
        bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            /* Pass #2 of cmsSaveProfileToIOhandler runs here with a real
             * io handler, re-exercising the trusted-count writers. */
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}