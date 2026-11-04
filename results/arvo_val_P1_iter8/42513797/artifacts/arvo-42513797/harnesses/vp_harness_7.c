#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the default error logger so we don't spam / slow down. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* text) {
    (void)id; (void)code; (void)text;
}

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!initialized) {
        cmsSetLogErrorHandler(QuietLog);
        initialized = 1;
    }

    /* Anchor: feed the raw bytes to the parser exactly as the reference
       harness does (it writes them to a file and opens that; here we open
       the identical bytes straight from memory -- same byte-to-API mapping,
       no prefix consumed, no re-encoding). The recorded PoC remains a valid
       seed because these are exactly the ICC profile bytes. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a few tags to force parsing/instantiation of in-memory tag
       structures (so the save path re-serializes cooked structures rather
       than blind-copying raw bytes). This drives MPE / sequence / etc.
       structures to be materialised before re-serialization. */
    cmsReadTag(hProfile, cmsSigGamutTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigBToD0Tag);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* NEW ROUTE: re-serialize entirely in memory via cmsSaveProfileToMem.
       This reaches cmsSaveProfileToIOhandler -> SaveTags -> the tag Write
       handlers, including Type_MPEcurve_Write -> WritePositionTable for any
       multiProcessElements ('mpet') tag whose stored count diverges from the
       allocated array -- the H3 sibling site. No filesystem, no FILE*
       ownership hazard. */
    cmsUInt32Number BytesNeeded = 0;

    /* First pass: query required size (NULL buffer). */
    if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) && BytesNeeded > 0) {
        void *mem = malloc(BytesNeeded);
        if (mem) {
            /* Second pass: actually serialize into the buffer. This is the
               pass that walks every tag through its Write handler. */
            cmsSaveProfileToMem(hProfile, mem, &BytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}