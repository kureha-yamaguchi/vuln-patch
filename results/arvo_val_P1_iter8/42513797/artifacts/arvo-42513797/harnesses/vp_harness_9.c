#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3 route: Type_MPEcurve_Write (and the whole re-serialization region) via
 * cmsSaveProfileToMem, a public entry point not touched by the accepted set.
 *
 * Anchor: feed (data,size) to cmsOpenProfileFromMem exactly as the reference
 * harness feeds them to cmsOpenProfileFromFile (raw bytes, no length prefix,
 * no re-encoding). The recorded PoC is a full ICC profile image, so passing
 * the whole buffer to the open-from-memory API preserves the byte-to-API
 * mapping that makes the PoC a valid seed.
 *
 * Explore: after opening, re-serialize the parsed profile through
 * cmsSaveProfileToMem (NEW public entry point into
 * cmsSaveProfileToIOhandler -> SaveTags -> per-tag Write handlers, including
 * Type_MPEcurve_Write / Type_ProfileSequenceId_Write -> WritePositionTable).
 *
 * In-memory only: no temp files, no FILE* ownership issues, no double-free.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: same raw bytes the reference harness hands to the open API. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a tag to realise lazily-parsed structures, mirroring the
       reference harness's generic reads (harmless if absent). */
    cmsReadTag(hProfile, cmsSigGamutTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Explore route #1: size query via cmsSaveProfileToMem.
       This drives cmsSaveProfileToIOhandler -> SaveTags (pass #1), which
       calls every tag's WritePtr handler, including Type_MPEcurve_Write and
       Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {

        /* Guard against pathological declared sizes. */
        if (bytesNeeded <= (cmsUInt32Number)(64u * 1024u * 1024u)) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number out = bytesNeeded;
                /* Explore route #2: full serialization into our buffer,
                   driving SaveTags pass #2 through the same Write handlers. */
                cmsSaveProfileToMem(hProfile, mem, &out);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}