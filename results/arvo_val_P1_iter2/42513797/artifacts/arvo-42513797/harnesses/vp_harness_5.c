#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Route: cmsOpenProfileFromMem (parse PoC bytes directly)
 *   -> cmsSaveProfileToMem (query size)        [cmsSaveProfileToIOhandler -> SaveTags -> ...]
 *   -> cmsSaveProfileToMem (serialize into buf)[Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID]
 *   -> re-open serialized blob and re-save (idempotence oracle)
 *
 * This enters the write region through the mem path using a self-allocated
 * buffer sized by the library's own query pass, so the heap-buffer-overflow
 * root cause (WriteSeqID indexing Seq->seq[n] past its allocation) is exercised
 * along the two-pass BytesNeeded route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: feed the raw PoC bytes to the parser exactly (no re-encoding). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* Touch a tag so any lazily-constructed structures get built before save. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Pass 1: query required size. This drives the full write pass #1 through
     * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed != 0 && needed < (64u * 1024u * 1024u)) {

        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number written = needed;

            /* Pass 2: actually serialize into our buffer. */
            if (cmsSaveProfileToMem(hProfile, buf, &written)) {

                /* Oracle: the serializer told us 'needed' bytes in the query
                 * pass; the actual write must not exceed that budget. If it did,
                 * the library overflowed our allocation conceptually and the
                 * two passes disagree on the layout. */
                if (written > needed) {
                    fprintf(stderr,
                            "[oracle:mem-size-mismatch] query=%u actual=%u\n",
                            needed, written);
                    abort();
                }

                /* Re-parse the serialized blob and serialize again. A correct
                 * round-trip of the write region should be stable in size: the
                 * profile we just wrote, when re-opened and re-queried, must
                 * report the same size (idempotence of serialization). */
                cmsHPROFILE hRound = cmsOpenProfileFromMem(buf, written);
                if (hRound) {
                    cmsUInt32Number needed2 = 0;
                    if (cmsSaveProfileToMem(hRound, NULL, &needed2) && needed2 != 0) {
                        if (needed2 != written) {
                            fprintf(stderr,
                                    "[oracle:roundtrip-size] first=%u second=%u\n",
                                    written, needed2);
                            abort();
                        }
                    }
                    cmsCloseProfile(hRound);
                }
            }
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}