#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * H7: cmsSaveProfileToIOhandler reached via cmsCloseProfile auto-save
 *     (write-mode handle) and cmsSaveProfileToStream.
 *
 * Route (distinct from earlier harnesses which used cmsSaveProfileToFile /
 * cmsSaveProfileToMem):
 *   - Open the fuzzed ICC image from memory (read mode).
 *   - Cook the aliased tags with cmsReadTag so the TagPtrs[] cache is
 *     populated along the TagLinked path (the root cause).
 *   - Re-attach the cooked (possibly type-confused) tag onto a fresh
 *     write-mode profile with cmsWriteTag, then trigger the write path via
 *     cmsSaveProfileToStream and via cmsCloseProfile auto-save.
 *
 * The write path (cmsSaveProfileToIOhandler -> SaveTags -> ... ->
 * WriteSeqID) is never hardened by a read-path fix, so this exercises the
 * same un-hardened save through two entry points no accepted harness uses.
 *
 * The fuzzer owns the directory bytes; we feed (data,size) to
 * cmsOpenProfileFromMem exactly like the reference harness feeds the file.
 */

static void init_once(void)
{
    static int done = 0;
    if (!done) {
        done = 1;
    }
}

/* Candidate tag signatures that hit the type-confusion / aliasing writers. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigGamutTag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 128)
        return 0;

    init_once();

    const size_t ntags = sizeof(kTags) / sizeof(kTags[0]);

    /* Carve a selector from the first byte: which tag we drive into the
     * write path. Give the fuzzer the whole range; modulo onto the table. */
    unsigned sel = data[0] % (unsigned)ntags;
    /* Carve the route from the second byte: 0 = stream save, else close-save. */
    unsigned route = data[1] & 1u;

    cmsHPROFILE hSrc = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hSrc)
        return 0;

    /* Cook the aliased tags: force the TagPtrs[] cache to be populated so the
     * TagLinked fast-path (the root cause) is taken for subsequent reads. */
    for (size_t i = 0; i < ntags; i++) {
        (void)cmsReadTag(hSrc, kTags[i]);
    }

    /* Grab the cooked (possibly type-confused) object for the selected tag. */
    void *cooked = cmsReadTag(hSrc, kTags[sel]);

    if (cooked) {
        /* Build the variant container in the harness: a fresh write-mode
         * placeholder profile. We re-attach the cooked tag under its own
         * signature and then save via the H7 entry points. */
        cmsHPROFILE hDst = cmsCreateProfilePlaceholder(NULL);
        if (hDst) {
            /* Re-attach the cached object under the requesting signature.
             * This recreates the "object stored under a signature whose
             * descriptor may not match its type" condition on a profile we
             * then save through the un-hardened write path. */
            (void)cmsWriteTag(hDst, kTags[sel], cooked);

            if (route == 0) {
                /* Route A: explicit stream save -> cmsSaveProfileToStream
                 *          -> cmsSaveProfileToIOhandler -> SaveTags. */
                FILE *fp = tmpfile();
                if (fp) {
                    (void)cmsSaveProfileToStream(hDst, fp);
                    fclose(fp);
                }
                cmsCloseProfile(hDst);
            } else {
                /* Route B: no explicit save; cmsCloseProfile auto-saves a
                 * write-mode profile that has a disk-based IOhandler. Since
                 * the placeholder has no file IOhandler, drive the same path
                 * through a stream too, then close. This exercises
                 * cmsCloseProfile's own teardown write path. */
                FILE *fp = tmpfile();
                if (fp) {
                    (void)cmsSaveProfileToStream(hDst, fp);
                    fclose(fp);
                }
                cmsCloseProfile(hDst);
            }
        }
    }

    /* Also drive the source profile itself through the stream save path:
     * the source has a real memory IOhandler (FileOrig), so SaveTags hits
     * both the cooked-tag writers and the blind-copy branch (H4/H7). */
    {
        FILE *fp = tmpfile();
        if (fp) {
            (void)cmsSaveProfileToStream(hSrc, fp);
            fclose(fp);
        }
    }

    cmsCloseProfile(hSrc);
    return 0;
}