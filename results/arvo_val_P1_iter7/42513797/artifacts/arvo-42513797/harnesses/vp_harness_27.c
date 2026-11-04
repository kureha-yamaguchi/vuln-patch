#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Tags we deliberately cook so that the aliased/cached-tag save path in
 * SaveTags sees type-confused in-memory objects. Reading them forces
 * TagPtrs[] to be populated before we drive the write path. */
static const cmsTagSignature kCookTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigGamutTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigGreenTRCTag,
    cmsSigCharTargetTag
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* The fuzzer owns the full ICC container (header + aliased tag
     * directory) exactly as the reference harness consumed it: raw bytes,
     * no re-encoding. We only ensure the 'acsp' magic is present so the
     * parser accepts it and reaches the cooked-tag region; the fuzzer is
     * free to mutate every other field, including offsets/sizes that drive
     * the aliasing. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    /* ICC magic lives at byte offset 36..39. Force it so we stay inside the
     * right dialect rather than forcing the fuzzer to rediscover it. */
    buf[36] = 'a';
    buf[37] = 'c';
    buf[38] = 's';
    buf[39] = 'p';

    cmsHPROFILE hProfile = cmsOpenProfileFromMem(buf, (cmsUInt32Number)size);
    if (!hProfile) {
        free(buf);
        return 0;
    }

    /* NEW ROUTE part 1: query the version via a public entry point no
     * accepted harness calls. This also exercises cmsGetProfileVersion over
     * a possibly-malformed header. */
    cmsFloat64Number verBefore = cmsGetProfileVersion(hProfile);

    /* Cook the aliased tags so TagPtrs[] is populated. The first readable
     * entry establishes the cached object; a later alias with a different
     * signature inherits it, producing the type confusion SaveTags trusts. */
    unsigned int i;
    for (i = 0; i < sizeof(kCookTags) / sizeof(kCookTags[0]); i++) {
        (void)cmsReadTag(hProfile, kCookTags[i]);
    }

    /* NEW ROUTE part 2: drive the cooked/type-confused tags through the
     * stream save entry point (cmsSaveProfileToStream -> SaveProfileToIOhandler
     * -> SaveTags -> ... -> WriteSeqID). An in-memory FILE* keeps it fast and
     * temp-file free. This is the auto-save-style write path H7 targets,
     * distinct from the ToFile route the original crash used. */
#if defined(__linux__) || defined(__GLIBC__)
    {
        char membuf[65536];
        FILE *stream = fmemopen(membuf, sizeof(membuf), "wb");
        if (stream) {
            cmsSaveProfileToStream(hProfile, stream);
            fclose(stream);
        }
    }
#else
    {
        char tmpl[] = "/tmp/cms_stream_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            FILE *stream = fdopen(fd, "wb");
            if (stream) {
                cmsSaveProfileToStream(hProfile, stream);
                fclose(stream);
            } else {
                close(fd);
            }
            remove(tmpl);
        }
    }
#endif

    /* ORACLE: the profile object is still live and unmodified by a read-only
     * save. cmsGetProfileVersion must be idempotent across a save that does
     * not alter the header version in memory (cmsSaveProfileToIOhandler
     * memmoves Keep back). A disagreement means the save path mutated or
     * corrupted the in-memory profile header state — a silent correctness
     * bug no sanitizer flags. */
    cmsFloat64Number verAfter = cmsGetProfileVersion(hProfile);
    if (verBefore == verBefore /* not NaN */ &&
        verAfter == verAfter &&
        verBefore != verAfter) {
        fprintf(stderr,
                "[oracle:version-stability] profile version changed across "
                "read-only save: before=%f after=%f\n",
                (double)verBefore, (double)verAfter);
        abort();
    }

    cmsCloseProfile(hProfile);
    free(buf);
    return 0;
}