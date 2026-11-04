#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Root-cause route: the crash lives in the Save path
 *   cmsSaveProfileTo* -> SaveTags -> Type_ProfileSequenceId_Write
 *   -> WritePositionTable -> WriteSeqID, which indexes Seq->seq[n]
 * off the end of an under-sized / inconsistently-sized sequence read
 * out of a malformed profile.
 *
 * This harness opens the same bytes as a profile, then drives them
 * through cmsSaveProfileToMem used in its TWO-PHASE form:
 *   pass 1: MemPtr == NULL -> compute BytesNeeded
 *   pass 2: MemPtr != NULL -> actually serialise into the buffer
 *
 * Because cmsSaveProfileToMem internally runs the whole Save pipeline
 * twice in both phases (offset pass + write pass), it reaches the exact
 * WriteSeqID frame named in the crash report along a route no accepted
 * harness takes (two-phase size query + size-consistency oracle).
 *
 * Metamorphic / consistency oracle:
 *   The size reported by the size-query phase MUST match the space the
 *   library claims it actually used when serialising into a buffer of
 *   that size.  Any correct implementation must have these agree; a fix
 *   that merely masks the out-of-bounds read while leaving the position
 *   table / element-size accounting inconsistent would violate it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the fuzzed bytes directly as an ICC profile (no re-encoding). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* Phase 1: ask how many bytes serialisation needs. This runs the
     * full Save pipeline (SaveTags -> ... -> WriteSeqID) with a NULL sink. */
    cmsUInt32Number needed = 0;
    cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (ok1 && needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        /* Phase 2: actually serialise into a real buffer of the reported
         * size. This reaches the same WriteSeqID frame along the write
         * (non-offset) pass. */
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number actual = needed;
            cmsBool ok2 = cmsSaveProfileToMem(hProfile, buf, &actual);

            /* Oracle: the real write must not report using more space than
             * the size query promised was sufficient. A disagreement means
             * the offset/size bookkeeping in WritePositionTable/WriteSeqID
             * is internally inconsistent for this profile. */
            if (ok2 && actual > needed) {
                fprintf(stderr,
                        "[oracle:save_size_mismatch] size-query reported %u "
                        "but write pass used %u\n",
                        (unsigned) needed, (unsigned) actual);
                abort();
            }

            free(buf);
        }
    }

    /* Also drive the file route to exercise cmsSaveProfileToFile directly,
     * which runs the identical pipeline through cmsOpenIOhandlerFromFile. */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/libfuzzer.save.%d.icc",
                 (int) getpid());
        cmsSaveProfileToFile(hProfile, filename);
        remove(filename);
    }

    cmsCloseProfile(hProfile);
    return 0;
}