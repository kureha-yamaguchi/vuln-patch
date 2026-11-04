#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H6: SaveTags route via cmsSaveProfileToMem.
 *
 * Keep the reference harness byte-to-API mapping EXACTLY: open the profile
 * from the raw (data,size) bytes, then drive the same parsed state through
 * the save path. The reference harness uses cmsOpenProfileFromFile; the
 * PoC bytes are a whole ICC profile, so cmsOpenProfileFromMem(data,size)
 * feeds them identically without the filesystem.
 *
 * The new route into the region is cmsSaveProfileToMem (a public entry point
 * into cmsSaveProfileToIOhandler -> SaveTags that no accepted harness reached
 * for this crash path). We query the size first (MemPtr == NULL), then
 * allocate and serialize into our own buffer that WE own and free; the
 * library never owns that buffer, so there is no double-free.
 */

static void silent_handler(cmsContext ContextID,
                           cmsUInt32Number ErrorCode,
                           const char *Text)
{
    (void)ContextID;
    (void)ErrorCode;
    (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int initialized = 0;
    if (!initialized) {
        cmsSetLogErrorHandler(silent_handler);
        initialized = 1;
    }

    if (size == 0)
        return 0;

    /* Same byte mapping as the reference harness: the raw input bytes ARE the
     * ICC profile. Open from memory so the PoC seeds this harness correctly. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of tags the way the reference harness does, so the
     * parsed state is materialised in TagPtrs[] before we re-serialize. */
    {
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigAToB0Tag);
    }

    /* NEW ROUTE: save to memory. This enters cmsSaveProfileToIOhandler ->
     * SaveTags, which re-serializes every tag through its WritePtr handler
     * using TagDescriptor->ElemCount. A count/data mismatch (e.g. an inflated
     * ProfileSequenceId count) overruns inside WriteSeqID along this path. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            /* Second pass: actually serialize into our own buffer.
             * The buffer is owned by the harness; the library writes into it
             * but does not take ownership, so we free it ourselves. */
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}