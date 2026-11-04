#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Tag signatures to probe. Reading several of them forces any aliased
 * (same-offset) directory entries to be "cooked" into TagPtrs[], which is
 * the precondition for the type-confusion root cause: a tag read as one
 * type (e.g. LUT8 -> cmsPipeline) later saved under a signature whose
 * writer expects a different type. We cook the tags, then let the SAVE
 * path (via a fresh placeholder + cmsCloseProfile auto-save, and via
 * cmsSaveProfileToMem) exercise the un-hardened write path. */
static const cmsTagSignature kProbeTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigMediaWhitePointTag,
    cmsSigGamutTag,
    cmsSigRedTRCTag,
    cmsSigGreenTRCTag,
    cmsSigBlueTRCTag,
};

#define NPROBE (sizeof(kProbeTags)/sizeof(kProbeTags[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* The PoC is a full ICC image. Keep the bytes-to-API mapping identical:
     * hand (data,size) straight to cmsOpenProfileFromMem, no re-encoding. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the profile version: exercises cmsGetProfileVersion, which SaveTags
     * also reads to drive DecideType. Not covered by prior harnesses. */
    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;

    /* Cook tags into memory. This forces the aliased/linked directory entries
     * through cmsReadTag so that a type-confused object becomes attached to a
     * signature whose writer will later cast it wrongly. We do NOT keep or
     * re-pass the returned pointers (avoids the library-owned-pointer UAF). */
    for (size_t i = 0; i < NPROBE; i++) {
        (void)cmsReadTag(hProfile, kProbeTags[i]);
    }

    /* ROUTE 1 (new): cmsSaveProfileToMem two-pass save of the source profile
     * with its cooked, possibly type-confused tags. This walks SaveTags via
     * cmsSaveProfileToIOhandler without any file I/O, exercising the same
     * un-hardened write path through a different entry point. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number n2 = needed;
                (void)cmsSaveProfileToMem(hProfile, mem, &n2);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);

    return 0;
}