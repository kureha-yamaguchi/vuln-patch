#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H2: WritePositionTable
 *
 * Root cause: WritePositionTable loops i < Count calling ElementFn for each,
 * trusting Count passed by the caller against the actually-allocated per-index
 * array. Type_ProfileSequenceId_Write passes Seq->n straight through as Count,
 * and WriteSeqID indexes Seq->seq[n] for n in [0, Count) with no revalidation.
 *
 * Route: open an ICC profile from memory (same bytes-to-API mapping as the
 * reference harness, just using the in-memory open instead of a temp file so
 * we run fast), then re-serialize it with cmsSaveProfileToMem. The save path
 * walks SaveTags -> Type_*_Write -> WritePositionTable, driving the loop bound
 * from the count field parsed out of the fuzzed profile. Any tag whose
 * serialized count exceeds its allocated element array overruns in the loop.
 *
 * The count field(s) live in the tag data the fuzzer mutates; we do NOT clamp
 * them. We feed the whole input straight to cmsOpenProfileFromMem so the PoC
 * (which is a complete ICC profile) is a valid seed and mutations of the
 * embedded tag counts reach WritePositionTable directly.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same mapping as the reference harness: the raw bytes ARE the profile.
       Use the in-memory open path so no filesystem round-trip is needed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of tags the way the reference harness does, so parsed
       state (including any count-bearing tags) is realized before the save. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);

    /* Drive the re-serialization path into SaveTags -> WritePositionTable.
       First ask for the needed size (pass #1 computes offsets and already
       walks every Write handler), then actually serialize into a buffer. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(hProfile, mem, &got);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}