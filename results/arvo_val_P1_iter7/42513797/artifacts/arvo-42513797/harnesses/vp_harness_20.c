#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* A spread of tag signatures to probe as RAW. Reading them as raw sets
   TagSaveAsRaw[i], driving SaveTags down the io->Write(io, TagSizes[i], Data)
   branch, which trusts TagSizes[i] / the raw Data buffer from the parsed file. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigGamutTag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Preserve the reference harness's byte-to-API mapping: the raw ICC bytes
       are handed straight to the profile parser.  cmsOpenProfileFromMem takes
       the same (data,size) the reference writes to a file and re-opens. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    const size_t nTags = sizeof(kTags) / sizeof(kTags[0]);

    /* First pass: force each tag to be cooked/raw-loaded into memory so that
       TagPtrs[i] and TagSaveAsRaw[i] get populated.  We query the size with a
       NULL buffer, then read the raw bytes into an owned buffer.  This takes
       the TagSaveAsRaw save branch in SaveTags (H5) rather than the cooked
       writer, and it also exercises the shared-offset / aliasing cache. */
    for (size_t i = 0; i < nTags; i++) {

        /* Query raw tag size (TagSaveAsRaw gets set on this read path). */
        cmsUInt32Number tagSize = cmsReadRawTag(hProfile, kTags[i], NULL, 0);
        if (tagSize == 0)
            continue;

        /* Cap the buffer we actually allocate, but ask the library for the
           full declared size.  The library records TagSizes[i] from the file;
           when SaveTags later does io->Write(io, TagSizes[i], Data) it trusts
           that value against the Data buffer it holds. */
        cmsUInt32Number want = tagSize;
        if (want > (cmsUInt32Number)(64u * 1024u))
            want = (cmsUInt32Number)(64u * 1024u);

        void *buf = malloc(want ? want : 1);
        if (!buf)
            continue;

        /* Read the raw tag bytes into our buffer.  This marks the tag as
           save-as-raw inside the profile. */
        cmsReadRawTag(hProfile, kTags[i], buf, want);

        free(buf);
    }

    /* Also read some tags cooked, to seed the aliasing / cached-object path
       that the root cause depends on (shared-offset directory entries create
       TagLinked aliases, type-confusing the cached object on save). */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* Now exercise the save path twice via the memory handler.  This is the
       H5 / H2 route: cmsSaveProfileToMem runs SaveTags once with a NULL
       handler (size pass) then again with a real memory handler (write pass),
       so the un-hardened write path is driven through an entry point the
       reference harness never reached, with lcms owning all I/O (no fclose
       ownership hazard). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {

        /* Bound the allocation so a corrupt/huge size field cannot OOM us. */
        if (needed <= (cmsUInt32Number)(16u * 1024u * 1024u)) {
            void *out = malloc(needed);
            if (out) {
                cmsUInt32Number got = needed;
                /* Second, writing pass through SaveTags -> raw-tag write and
                   (for cooked tags) Type_*_Write / WritePositionTable. */
                cmsSaveProfileToMem(hProfile, out, &got);
                free(out);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}