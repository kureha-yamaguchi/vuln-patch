#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's own error reporting so we run fast and don't
   get flooded; we only care about sanitizer-detected faults. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* txt)
{
    (void)id; (void)code; (void)txt;
}

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 128)   /* need at least a plausible ICC header */
        return 0;

    if (!g_inited) {
        cmsSetLogErrorHandler(QuietLog);
        g_inited = 1;
    }

    /* Anchor: feed the PoC bytes to the in-memory open API exactly as the
       reference harness feeds them to the file API (no re-encoding). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook every tag in directory order so that any tag reached through a
       TagLinked alias (two directory entries sharing one offset) becomes a
       cached in-memory object. This is what makes the cached-path type
       confusion possible: a cmsPipeline (from Type_LUT8_Read) ends up cached
       under a signature whose writer expects a different object. */
    cmsUInt32Number tagCount = cmsGetTagCount(hProfile);
    if (tagCount > 256) tagCount = 256;  /* keep per-input work bounded */

    for (cmsUInt32Number i = 0; i < tagCount; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        if (sig == (cmsTagSignature)0)
            continue;
        /* Reading cooks the tag; the cached object persists for the save. */
        void* p = cmsReadTag(hProfile, sig);
        (void)p;
    }

    /* Explicitly re-attach the profile-sequence-id tag using whatever cached
       object currently sits under it. If that cached object is a type-confused
       pipeline (shared offset with an mft1/mft2 LUT tag), cmsWriteTag marks it
       as live user data so SaveTags will drive it through
       Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID. */
    {
        void* seq = cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        if (seq) {
            cmsWriteTag(hProfile, cmsSigProfileSequenceIdTag, seq);
        }
    }

    /* NEW ROUTE: save through cmsSaveProfileToStream (a route-in not yet
       exercised by this set) using a real FILE* backed by tmpfile().
       This funnels into cmsSaveProfileToIOhandler -> SaveTags, the same
       un-hardened write path, but via a distinct public entry point than the
       ToFile / ToMem harnesses. The stream IOhandler exercises a different
       io vtable while hitting the identical type-confusion sink. */
    FILE* stream = tmpfile();
    if (stream) {
        cmsSaveProfileToStream(hProfile, stream);
        fclose(stream);
    }

    /* Also exercise the memory-sizing pass (NULL dst, compute BytesNeeded),
       which runs SaveTags once more against a NULL handler and is a sibling
       of the two-pass save; still reaches the same writer selection. */
    {
        cmsUInt32Number needed = 0;
        cmsSaveProfileToMem(hProfile, NULL, &needed);
    }

    cmsCloseProfile(hProfile);
    return 0;
}