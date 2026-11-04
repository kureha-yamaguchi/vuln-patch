#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H2: reach WriteSeqID via the memory-save route.
 *
 * Root cause: cmsReadTag returns a cached (cooked) tag object without
 * validating that the stored object's type matches the type the requested
 * signature supports. When two directory entries share an offset, an alias
 * (TagLinked) is created; reading the aliasing signature hands back the
 * other tag's object (e.g. a cmsPipeline from Type_LUT8_Read) typed as the
 * aliasing signature (e.g. ProfileSequenceId). Saving the profile then casts
 * the pipeline to cmsSEQ and WriteSeqID over-reads.
 *
 * The anchor harness fed the PoC bytes to the open-from-memory API, read all
 * tags (cooking them), re-attached the psid tag, and saved. The original
 * target saved to a file; this variant saves to a *memory handler*
 * (cmsSaveProfileToMem), which runs SaveTags twice (sizing pass + write pass)
 * and reaches the same un-hardened write path through a different top-level
 * entry point.
 *
 * We do NOT hard-code the PoC; the fuzzer owns offsets/signatures. We only
 * repair the 'acsp' magic at the fixed location so mutated inputs still enter
 * the ICC parsing dialect, then drive the cooked state into the ToMem save.
 */

/* A reasonable spread of tag signatures to cook so that whatever aliasing the
 * fuzzer builds, the destination tag gets its object cached before save. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigBToA1Tag,
    cmsSigBToA2Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigGamutTag,
    cmsSigRedTRCTag,
    cmsSigGreenTRCTag,
    cmsSigBlueTRCTag,
    cmsSigGrayTRCTag,
    cmsSigNamedColor2Tag,
    cmsSigColorantTableTag,
};

static const size_t kNumTags = sizeof(kTags) / sizeof(kTags[0]);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a full ICC header (128 bytes) to be meaningful. */
    if (size < 128)
        return 0;

    /* Make a mutable copy so we can splice the fixed container fields in. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force the 'acsp' magic at offset 36 so mutated inputs still parse as
     * ICC profiles and take the directory/tag branch. The rest of the header
     * (version, size, tag count, directory entries) is left to the fuzzer. */
    buf[36] = 'a';
    buf[37] = 'c';
    buf[38] = 's';
    buf[39] = 'p';

    cmsHPROFILE hProfile = cmsOpenProfileFromMem(buf, (cmsUInt32Number)size);
    if (!hProfile) {
        free(buf);
        return 0;
    }

    /* Cook every candidate tag we can. This populates TagPtrs[] so that a
     * later read of an aliasing signature returns the cached (possibly
     * type-confused) object instead of re-parsing. Order matters: the aliased
     * destination tag must be cooked before we save. Reading everything
     * guarantees that regardless of which pair the fuzzer linked. */
    for (size_t i = 0; i < kNumTags; i++) {
        /* cmsReadTag returns a pointer the library still owns; do not free. */
        (void)cmsReadTag(hProfile, kTags[i]);
    }

    /* Re-attach the ProfileSequenceId tag's cached object under its own
     * signature, mirroring the anchor flow (read -> write -> save). This marks
     * the tag as user-modified so SaveTags cooks it through the type handler
     * rather than blind-copying, exercising Type_ProfileSequenceId_Write ->
     * WritePositionTable -> WriteSeqID on the cached object. */
    void *psid = cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    if (psid != NULL) {
        (void)cmsWriteTag(hProfile, cmsSigProfileSequenceIdTag, psid);
    }

    /* H2 route: save to a memory handler instead of a file.
     * cmsSaveProfileToMem invokes cmsSaveProfileToIOhandler, which runs
     * SaveTags twice (NULL sizing handler, then the real memory handler),
     * both over the same cached/type-confused in-memory tags. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        void *mem = malloc(needed);
        if (mem) {
            (void)cmsSaveProfileToMem(hProfile, mem, &needed);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    free(buf);
    return 0;
}