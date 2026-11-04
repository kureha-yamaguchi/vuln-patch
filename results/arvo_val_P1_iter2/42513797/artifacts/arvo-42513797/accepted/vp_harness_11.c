#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Route: open the fuzzed ICC profile from MEMORY (cmsOpenProfileFromMem),
 * then drive it through cmsSaveProfileToMem -- a public entry point that is
 * NOT exercised by the accepted harnesses as the save route for this PoC.
 *
 * cmsSaveProfileToMem() internally calls cmsSaveProfileToIOhandler() which
 * calls SaveTags() -> Type_ProfileSequenceId_Write() -> WritePositionTable()
 * -> WriteSeqID(), the exact crash region. This reaches the same region
 * through the memory-IO handler instead of the file-IO handler, exercising
 * the two-pass (compute size then write) size-query path of
 * cmsSaveProfileToMem (BytesNeeded==NULL buffer first, then real buffer),
 * which the file path does not take.
 *
 * It also forces a read-back of the saved blob by re-opening the serialized
 * bytes with cmsOpenProfileFromMem and asking for its version -- a
 * metamorphic save/reopen round trip that no accepted harness performs.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Pass #1: query the size needed to serialize this profile.
     * This runs the full SaveTags()/WritePositionTable()/WriteSeqID()
     * path into a NULL output IO handler. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {

        void *buffer = malloc(bytesNeeded);
        if (buffer) {
            cmsUInt32Number bytesWritten = bytesNeeded;

            /* Pass #2: actually serialize into the allocated buffer.
             * Same region, real write path. */
            if (cmsSaveProfileToMem(hProfile, buffer, &bytesWritten)) {

                /* Metamorphic round-trip: the serialized blob must itself be
                 * a parseable profile, and its reported save-size must not
                 * exceed what the size-query promised. */
                if (bytesWritten > bytesNeeded) {
                    fprintf(stderr,
                        "[oracle:save-size-grew] second pass wrote %u > queried %u\n",
                        (unsigned)bytesWritten, (unsigned)bytesNeeded);
                    abort();
                }

                cmsHPROFILE hReopened = cmsOpenProfileFromMem(buffer, bytesWritten);
                if (hReopened) {
                    /* Touch the reopened profile along read paths. */
                    (void) cmsGetProfileVersion(hReopened);
                    (void) cmsGetColorSpace(hReopened);
                    (void) cmsGetPCS(hReopened);
                    cmsCloseProfile(hReopened);
                }
            }
            free(buffer);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}