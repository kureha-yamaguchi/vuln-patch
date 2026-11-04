#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H2: WriteSeqID sibling-bug harness.
 *
 * Root cause: WritePositionTable / WriteSeqID trust cmsSEQ->n (the stored
 * table count) without checking it against the number of seq[] entries that
 * were actually allocated when the ProfileSequenceId / ProfileSequenceDesc
 * tag was parsed.  A profile whose stored count exceeds the real array length
 * makes the save-time writer walk off the end of seq[].
 *
 * Route: cmsOpenProfileFromMem(data,size) -> cmsSaveProfileToMem(...).
 * The save path drives SaveTags -> Type_ProfileSequenceId_Write ->
 * WritePositionTable -> WriteSeqID, which is exactly the crashing call chain,
 * but reached through the in-memory save API (cmsSaveProfileToMem) that the
 * reference harness never calls — a different route into the same region.
 *
 * Anchor: the fuzz bytes are handed to cmsOpenProfileFromMem verbatim, the
 * same bytes-to-API mapping the recorded PoC was shaped for (the reference
 * harness wrote the bytes to a file and opened with cmsOpenProfileFromFile;
 * cmsOpenProfileFromMem consumes the identical byte layout).  So the recorded
 * ICC blob remains a valid seed, and libFuzzer mutations of the tag directory,
 * the stored sequence count and the record bytes explore the undersized-array
 * condition this site assumes away.
 */

static void ensure_init(void) {
    /* lcms2 needs no explicit global init for the memory-profile path;
       context creation happens lazily inside cmsOpenProfileFromMem. */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        ensure_init();
        inited = 1;
    }

    if (size < 128)   /* need at least a plausible ICC header + a tag entry */
        return 0;

    /* Open the profile straight from memory — same byte layout the PoC uses. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the sequence tags so any lazily-parsed cmsSEQ structure is fully
       materialised in memory before the save re-walks it.  cmsReadTag returns
       a pointer owned by the profile; do not free it. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /*
     * Primary route: in-memory save.  First pass queries the required size,
     * second pass actually serialises.  Both passes run SaveTags over the
     * unvalidated cmsSEQ, so the trusted-count writer is exercised twice.
     *
     * This is the fix-generalisation test: on a fixed build the stored count
     * is bounded against the real array and the save simply fails/truncates;
     * on the vulnerable build WriteSeqID reads past seq[].
     */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
        bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {

        void *buf = malloc(bytesNeeded);
        if (buf) {
            cmsUInt32Number cap = bytesNeeded;
            /* Actual serialisation pass — this is where WriteSeqID walks
               seq[] for n up to the stored (possibly oversized) count. */
            (void) cmsSaveProfileToMem(hProfile, buf, &cap);
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}