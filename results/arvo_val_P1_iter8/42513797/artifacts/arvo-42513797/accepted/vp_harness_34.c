#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

static int g_init = 0;

static void quiet_handler(cmsContext ContextID, cmsUInt32Number ErrorCode, const char *Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!g_init) {
        cmsSetLogErrorHandler(quiet_handler);
        g_init = 1;
    }

    /* Keep the reference harness's byte-to-API mapping: the whole (data,size)
       buffer is the ICC profile, opened directly from memory. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Exercise the same read-side touches the reference harness does, so the
       parsed tag state is realized before we re-serialize it. */
    {
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigGamutTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    }

    /* NEW ROUTE (H6 / H7): drive the SaveTags re-serialization path through the
       in-memory save entry point rather than the file path the reference uses.
       This reaches cmsSaveProfileToIOhandler -> SaveTags -> each Write handler
       with TagDescriptor->ElemCount against the parsed tag data, without any
       temp files and without the stream double-free ownership hazard.

       Pass #1: query required size (MemPtr == NULL). This alone runs
       _cmsWriteHeader + SaveTags fully on the NULL IO handler, which is exactly
       where WriteSeqID / WritePositionTable dereference Seq->seq[n]. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {

        /* Pass #2: actually serialize into a heap buffer we own. This runs
           SaveTags a second time against a real IO handler. The buffer is
           ours to free; the library does not retain it. */
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsUInt32Number outSize = bytesNeeded;
            cmsSaveProfileToMem(hProfile, mem, &outSize);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}