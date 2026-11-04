#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H6: SaveTags route.
 *
 * Keep the reference harness's byte-to-API mapping EXACTLY so the recorded PoC
 * still reaches the known crash: open the raw (data,size) as an in-memory
 * profile, then drive it through the save path (SaveTags via
 * cmsSaveProfileToIOhandler).
 *
 * New route: instead of cmsSaveProfileToFile, drive the same parsed profile
 * through cmsSaveProfileToMem (two-pass: query size, then serialize). This
 * reaches SaveTags -> LocalTypeHandler.WritePtr with TagDescriptor->ElemCount
 * on the in-memory save wrapper, a distinct public entry point from the one the
 * accepted file-based crash used, without any temp files or caller-owned
 * stream to double-close.
 */

static void silent_log(cmsContext id, cmsUInt32Number code, const char* text) {
    (void)id; (void)code; (void)text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(silent_log);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Same byte-to-API mapping as the reference harness: feed (data,size)
     * verbatim as an ICC profile image. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of read paths to mirror the reference harness's state
     * priming without affecting the save path. */
    (void)cmsGetProfileVersion(hProfile);

    /* New route into the region: in-memory save path.
     * Pass #1: query required size (also runs SaveTags internally). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void* mem = malloc(needed);
        if (mem) {
            cmsUInt32Number avail = needed;
            /* Pass #2: actually serialize into our buffer. This drives
             * SaveTags -> WritePtr with the parsed tag's declared count. */
            cmsSaveProfileToMem(hProfile, mem, &avail);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}