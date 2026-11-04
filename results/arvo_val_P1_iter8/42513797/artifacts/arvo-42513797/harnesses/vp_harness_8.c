#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H3: Type_MPEcurve_Write route.
 *
 * Anchor: feed the raw (data,size) bytes to cmsOpenProfileFromMem exactly the
 * way the reference harness feeds them to the profile parser, then re-serialize
 * with cmsSaveProfileToMem.  That drives SaveTags over every tag the parsed
 * profile carries -- including, for an 'mpet' / MPE-curve tag, the
 * Type_MPEcurve_Write -> WritePositionTable path which makes the same
 * count-vs-allocation assumption as the recorded WriteSeqID crash.
 *
 * The recorded PoC is a file; cmsOpenProfileFromMem takes exactly the same
 * on-disk ICC byte layout, so the PoC's byte-to-API mapping is preserved.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the profile straight from the fuzz bytes (same layout the reference
     * harness wrote to a temp file before cmsOpenProfileFromFile). In-memory
     * avoids temp files and FILE* ownership pitfalls. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of tags to force lazy parsing of tag contents (same spirit
     * as the reference harness's cmsReadTag calls). This materializes the
     * in-memory structures that the save path will re-serialize. */
    (void)cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void)cmsReadTag(hProfile, cmsSigDToB0Tag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Route into the region: re-serialize into memory. This is the NEW entry
     * point (cmsSaveProfileToMem) that reaches cmsSaveProfileToIOhandler ->
     * SaveTags -> the Write handlers, including Type_MPEcurve_Write for an
     * 'mpet' tag.  We do the sizing pass first, then a real write pass. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            /* Second, full write pass exercises the Write handlers end to end. */
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}