#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence the library's logging so it doesn't slow the fuzzer. */
static void QuietHandler(cmsContext id, cmsUInt32Number code, const char* text) {
    (void)id; (void)code; (void)text;
}

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        cmsSetLogErrorHandler(QuietHandler);
        g_inited = 1;
    }

    if (size < 128)
        return 0;

    /* Anchor: feed the raw fuzz bytes to the in-memory profile parser,
       exactly as the PoC was shaped (no re-encoding, no length prefix). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* New route-in: query version + context id (not exercised by prior set). */
    (void)cmsGetProfileVersion(hProfile);
    (void)cmsGetProfileContextID(hProfile);

    /* H1 variant: cook EVERY tag in directory order so that any aliased
       (shared-offset) directory entry gets its object cached under a
       signature whose descriptor type differs from the stored object's
       actual type. cmsGetTagSignature order means an aliasing source
       (e.g. an A2B0/mft1 body) can be cooked first, and the destination
       signature (desc/cprt/wtpt/rXYZ/psid ...) then returns the cached,
       type-confused object. */
    cmsUInt32Number nTags = cmsGetTagCount(hProfile);
    if (nTags > 256) nTags = 256; /* keep per-input work bounded */

    for (cmsUInt32Number i = 0; i < nTags; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        if (sig == (cmsTagSignature)0)
            continue;

        /* Cook the tag (may return a cached, possibly type-confused object). */
        void* ptr = cmsReadTag(hProfile, sig);

        /* H1: re-attach the cooked object under its own signature so the
           save path treats it as a user-modified (Data != NULL) cooked tag
           and dispatches through the descriptor's writer / DecideType for
           that signature -- the exact confusion SaveTags trusts. */
        if (ptr) {
            cmsWriteTag(hProfile, sig, ptr);
        }
    }

    /* Drive into the un-hardened write path through cmsSaveProfileToMem,
       which runs SaveTags twice (NULL handler sizing pass, then a real
       memory handler). This is a distinct save entry point from the PoC's
       cmsSaveProfileToFile, and no FILE* / fclose ownership to mishandle. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void* mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(hProfile, mem, &got);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}