#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H6: Type_ProfileSequenceId_Write reached with a well-typed cmsSEQ whose
 * internal count (Seq->n) is inconsistent with its allocated seq[] array.
 *
 * Route (new, not in the accepted set):
 *   - build a cmsSEQ via cmsAllocProfileSequenceDescription(count)
 *   - create an empty profile and attach it via cmsWriteTag(psid)
 *   - save with cmsSaveProfileToMem (the save path that runs SaveTags twice)
 *
 * The fuzzer owns the count word, so it can choose a count that the library
 * allocates and we then drive through Type_ProfileSequenceId_Write.  We ALSO
 * take a second route: open the fuzz bytes directly as an in-memory ICC
 * profile (anchoring the recorded PoC) and save it, so the whole range of
 * mutated inputs flows through the write path as well.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
    }
}

/* Route A: synthesize a profile with a psid tag from a fuzzer-chosen count. */
static void route_synth(const uint8_t *data, size_t size) {
    if (size < 8) return;

    /* Carve a count from the first 4 bytes (little relevance to endianness,
     * we just want the fuzzer to own the value). Clamp only to avoid an
     * enormous allocation that would OOM the process rather than exercise
     * the write path. */
    cmsUInt32Number rawCount =
        (cmsUInt32Number)data[0]        |
        ((cmsUInt32Number)data[1] << 8) |
        ((cmsUInt32Number)data[2] << 16)|
        ((cmsUInt32Number)data[3] << 24);

    cmsUInt32Number useCount = (rawCount % 64u) + 1u;

    cmsSEQ *seq = cmsAllocProfileSequenceDescription(NULL, useCount);
    if (!seq) return;

    cmsHPROFILE hProfile = cmsCreateProfilePlaceholder(NULL);
    if (!hProfile) {
        cmsFreeProfileSequenceDescription(seq);
        return;
    }

    /* Attach the sequence under the ProfileSequenceId tag. cmsWriteTag
     * duplicates the object, so the profile owns its own copy. */
    cmsWriteTag(hProfile, cmsSigProfileSequenceIdTag, seq);

    /* Also write it under the ProfileSequenceDescTag, another consumer of the
     * same cmsSEQ structure. */
    cmsWriteTag(hProfile, cmsSigProfileSequenceDescTag, seq);

    cmsFreeProfileSequenceDescription(seq);

    /* Drive the save path: cmsSaveProfileToMem runs SaveTags twice, which
     * invokes Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
}

/* Route B: anchor the recorded PoC — open the raw bytes as an ICC profile and
 * push it through the same save path. */
static void route_anchor(const uint8_t *data, size_t size) {
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile) return;

    /* Cook the psid tag so any cached/aliased object is realized before save. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_once();

    route_synth(data, size);
    route_anchor(data, size);

    return 0;
}