#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * H3: Type_MPEcurve_Write route.
 *
 * Root cause under study: cmsReadTag returns a cached in-memory object
 * without checking its type matches the requested signature's descriptor.
 * SaveTags then picks the writer from the signature's descriptor and casts
 * the cached object to the wrong type, reading past its allocation.
 *
 * This harness opens a NEW ROUTE that no accepted harness uses:
 *   - cmsOpenProfileFromMem (in-memory input, not file)
 *   - cmsReadTag on multiProcessElement-bearing signatures (DToB0 etc.)
 *     to cook an MPE pipeline into the in-memory tag slot
 *   - cmsWriteTag to re-attach the cooked object under a different
 *     signature, forcing type confusion through a different writer
 *     (Type_MPEcurve_Write / WritePositionTable)
 *   - cmsSaveProfileToFile as the save entry point (not ToMem/ToStream),
 *     which no accepted harness reaches.
 *
 * The fuzzer owns the raw ICC bytes (the recorded PoC is a valid seed:
 * same bytes-to-API mapping, we hand (data,size) straight to the loader).
 * A few leading control bytes choose which signatures to cook and which
 * destination signature to re-attach under, letting mutations grow the
 * stage count / element count beyond the allocation.
 */

static int g_init = 0;

/* Candidate signatures whose on-disk types can be pipelines / MPEs. */
static const cmsTagSignature kCookTags[] = {
    cmsSigDToB0Tag,
    cmsSigDToB1Tag,
    cmsSigDToB2Tag,
    cmsSigDToB3Tag,
    cmsSigBToD0Tag,
    cmsSigBToD1Tag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigGamutTag,
    cmsSigPreview0Tag
};

/* Destination signatures to re-attach the cooked object under, forcing
 * SaveTags to use a different writer than the object's real type. */
static const cmsTagSignature kDestTags[] = {
    cmsSigDToB0Tag,          /* Type_MPEcurve_Write path (DToB -> mpet)  */
    cmsSigDToB1Tag,
    cmsSigBToD0Tag,
    cmsSigProfileSequenceIdTag,  /* psid: the PoC's confusion            */
    cmsSigAToB0Tag,
    cmsSigBToA0Tag
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        /* lcms initialises lazily; nothing mandatory here, but keep the
         * once-only pattern cheap for future needs. */
        g_init = 1;
    }

    if (size < 2)
        return 0;

    /* Carve two control bytes, then hand the FULL buffer to the loader so
     * the recorded PoC remains a valid seed (no length prefix, no re-encode). */
    unsigned cook_sel = data[0] % (unsigned)(sizeof(kCookTags) / sizeof(kCookTags[0]));
    unsigned dest_sel = data[1] % (unsigned)(sizeof(kDestTags) / sizeof(kDestTags[0]));

    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* 1) Cook an MPE / pipeline object into an in-memory tag slot.
     *    This drives Type_LUT8_Read / MPE reads and fills TagPtrs[]. */
    cmsTagSignature cookSig = kCookTags[cook_sel];
    void *cooked = cmsReadTag(hProfile, cookSig);

    /* Also cook a couple of sibling pipeline tags so aliasing /
     * cache paths are more likely to be populated. */
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);

    /* 2) Re-attach the cooked object under a different destination
     *    signature. SaveTags will select the destination descriptor's
     *    writer and cast the (possibly wrongly typed) object through it,
     *    exercising Type_MPEcurve_Write / WritePositionTable along a
     *    route the read-path fix would not harden. */
    if (cooked) {
        cmsTagSignature destSig = kDestTags[dest_sel];
        cmsWriteTag(hProfile, destSig, cooked);
    }

    /* 3) Save via the file entry point (not reached by any accepted
     *    harness). This runs SaveTags over the cooked/re-attached tags. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.icc", (int)getpid_placeholder());
    cmsSaveProfileToFile(hProfile, filename);
    remove(filename);

    cmsCloseProfile(hProfile);
    return 0;
}

/* getpid without pulling <unistd.h> ordering concerns; keep it tiny. */
#include <unistd.h>
static inline int getpid_placeholder(void) { return (int)getpid(); }