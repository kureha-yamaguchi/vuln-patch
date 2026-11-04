#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Tags to touch so cached/cooked and raw-save paths are exercised before save. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigBToA0Tag,
    cmsSigGamutTag,
    cmsSigGreenColorantTag,
    cmsSigRedColorantTag,
    cmsSigBlueColorantTag,
    cmsSigMediaWhitePointTag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Feed the PoC bytes to the API exactly as the reference harness does:
       raw (data,size) into an in-memory profile, no prefix, no re-encoding. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    const size_t nTags = sizeof(kTags) / sizeof(kTags[0]);

    /* First: force raw reads of a few tags so TagSaveAsRaw[] gets set.
       Query the raw size (NULL buffer), then read into a real buffer. This
       drives the SaveTags raw-tag branch (io->Write(io, TagSizes[i], Data))
       through cmsReadRawTag rather than cmsReadTag. */
    for (size_t i = 0; i < nTags; i++) {
        cmsUInt32Number rawSize = cmsReadRawTag(hProfile, kTags[i], NULL, 0);
        if (rawSize == 0)
            continue;
        cmsUInt32Number cap = rawSize;
        if (cap > (cmsUInt32Number)(64 * 1024))
            cap = (cmsUInt32Number)(64 * 1024);
        void *buf = malloc(cap);
        if (!buf)
            continue;
        cmsReadRawTag(hProfile, kTags[i], buf, cap);
        free(buf);
    }

    /* Then: cook a couple of tags normally so the cached type-confusion /
       aliased-tag path is also present when we save. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* NEW ROUTE: save via cmsSaveProfileToStream — a public entry point no
       accepted harness has used. cmsSaveProfileToStream wraps the FILE* in a
       stream IOhandler and closes it itself via cmsCloseIOhandler, which calls
       fclose on our behalf. Ownership rule: we must NOT fclose it ourselves.
       Using tmpfile() avoids any path/cleanup surface; the library closes it. */
    FILE *stream = tmpfile();
    if (stream) {
        /* cmsSaveProfileToStream runs SaveTags through cmsSaveProfileToIOhandler,
           driving the un-hardened write path into WritePositionTable / WriteSeqID
           and the raw-tag save branch. The library owns `stream` from here. */
        cmsSaveProfileToStream(hProfile, stream);
        /* Do NOT fclose(stream): cmsSaveProfileToStream already closed it. */
    }

    cmsCloseProfile(hProfile);
    return 0;
}