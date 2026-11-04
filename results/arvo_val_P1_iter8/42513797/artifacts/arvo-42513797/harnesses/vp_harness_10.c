#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        cmsSetLogErrorHandler(NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    ensure_init();

    /* Feed the PoC bytes to the API exactly as the reference harness does:
       the whole (data, size) buffer is the ICC profile. Use the in-memory
       open so there is no file ownership to confuse. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch some tags so that structures (including MPE / multiProcessElements
       and sequence tags) get fully parsed into memory, mirroring the reference
       harness's tag reads, and giving the save path real Data pointers. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadTag(hProfile, cmsSigAToB0Tag);          /* lut / MPE pipeline tags */
    cmsReadTag(hProfile, cmsSigDToB0Tag);          /* multiProcessElement path */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* NEW ROUTE: re-serialize through cmsSaveProfileToMem ->
       cmsSaveProfileToIOhandler -> SaveTags -> Type_MPEcurve_Write /
       Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID.
       This is a public entry point no accepted harness drives, and it
       avoids the file/stream ownership pitfalls entirely.

       First pass: query required size (MemPtr == NULL). */
    cmsUInt32Number BytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) && BytesNeeded > 0) {

        /* Guard against absurd sizes so the harness stays fast/clean. */
        if (BytesNeeded <= (64u * 1024u * 1024u)) {
            void *mem = malloc(BytesNeeded);
            if (mem) {
                /* Second pass: actually serialize. This runs every Write
                   handler including Type_MPEcurve_Write and WriteSeqID. */
                cmsUInt32Number out = BytesNeeded;
                cmsSaveProfileToMem(hProfile, mem, &out);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}