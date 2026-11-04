#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H7: cmsSaveProfileToIOhandler reached via cmsSaveProfileToStream and
 * cmsCloseProfile (write-mode auto-save). We anchor on the PoC's aliased
 * psid/LUT8 directory (fuzzer owns the directory bytes), cook the tags with
 * cmsReadTag so the cached type-confused object is taken, re-attach with
 * cmsWriteTag, then drive the save through the stream / close auto-save paths
 * that no accepted harness exercises.
 *
 * Ownership note: cmsSaveProfileToStream wraps the FILE* in a stream IO
 * handler and closes it internally via cmsCloseIOhandler/FileClose, which
 * calls fclose. We must NOT fclose() that stream ourselves afterwards.
 */

/* A set of tag signatures to probe for the aliased cooked-tag path. The
 * fuzzer picks which ones to touch via a carved bitmask; the rest are driven
 * by the PoC/mutations. */
static const cmsTagSignature kProbeTags[] = {
    cmsSigProfileSequenceIdTag,   /* the PoC's own aliasing destination */
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigMediaWhitePointTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigGamutTag,
    cmsSigDToB0Tag
};
#define NPROBE ((int)(sizeof(kProbeTags)/sizeof(kProbeTags[0])))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least the ICC header (128 bytes) plus a couple of control
     * bytes we carve for steering. */
    if (size < 2)
        return 0;

    /* Carve steering bytes from the tail so they don't disturb the ICC
     * header / directory bytes at the front (which must stay a valid-ish
     * profile for the parse). */
    uint8_t mode  = data[size - 1];
    uint8_t touch = data[size - 2];

    /* The library needs the real profile bytes; pass them through unaltered,
     * exactly as the reference harness does (no re-encoding, no prefix). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook the aliased tags so the cached (possibly type-confused) in-memory
     * object is produced. This is the "cooked-tag-then-save" precondition. */
    int i;
    for (i = 0; i < NPROBE; i++) {
        if (touch & (1u << (i & 7))) {
            void *p = cmsReadTag(hProfile, kProbeTags[i]);
            if (p) {
                /* Re-attach the cooked object under its own signature so the
                 * save path writes the in-memory (Data != NULL) branch using
                 * the signature's descriptor/writer -- the un-hardened route. */
                cmsWriteTag(hProfile, kProbeTags[i], p);
            }
        }
    }

    /* Touch uncovered public query APIs -- a distinct route into the region's
     * supporting code and a cheap sanity read. */
    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    cmsContext ctx = cmsGetProfileContextID(hProfile);
    (void)ctx;

    /* Oracle: profile version reported by the library must be a sane,
     * finite, non-negative ICC version. Any correct implementation never
     * reports a negative or absurd version from a parsed profile. This
     * catches a header-field corruption that never crashes. */
    if (ver < 0.0 || ver > 100.0) {
        fprintf(stderr,
                "[oracle:profile-version] cmsGetProfileVersion returned %f\n",
                (double)ver);
        abort();
    }

    /* Select the save/auto-save entry point from the carved mode byte. Each
     * branch is a distinct route to cmsSaveProfileToIOhandler -> SaveTags ->
     * the type-confused writer. */
    switch (mode % 4u) {

    case 0: {
        /* Stream route. cmsSaveProfileToStream OWNS and CLOSES the FILE*
         * via its stream IO handler -- we must NOT fclose() it here. */
        char nm[64];
        snprintf(nm, sizeof(nm), "/tmp/lcms_h7_%d.icc", (int)getpid());
        FILE *stream = fopen(nm, "wb");
        if (stream) {
            cmsSaveProfileToStream(hProfile, stream);
            /* Do not fclose(stream): the IO handler already closed it. */
        }
        cmsCloseProfile(hProfile);
        remove(nm);
        break;
    }

    case 1: {
        /* Memory-handler route (runs SaveTags twice internally). */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsSaveProfileToMem(hProfile, mem, &needed);
                free(mem);
            }
        }
        cmsCloseProfile(hProfile);
        break;
    }

    case 2: {
        /* File route -- distinct public save entry, exercises
         * cmsSaveProfileToFile -> cmsSaveProfileToIOhandler. */
        char nm[64];
        snprintf(nm, sizeof(nm), "/tmp/lcms_h7f_%d.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, nm);
        remove(nm);
        cmsCloseProfile(hProfile);
        break;
    }

    default: {
        /* Auto-save-on-close route: re-open fresh in write mode, copy the
         * cooked (type-confused) tags across, and let cmsCloseProfile trigger
         * the auto-save of the dirty profile through SaveTags -- hitting the
         * un-hardened write path WITHOUT an explicit save call. */
        char nm[64];
        snprintf(nm, sizeof(nm), "/tmp/lcms_h7w_%d.icc", (int)getpid());
        cmsHPROFILE hWrite = cmsOpenProfileFromFile(nm, "w");
        if (hWrite) {
            for (i = 0; i < NPROBE; i++) {
                if (touch & (1u << (i & 7))) {
                    void *p = cmsReadTag(hProfile, kProbeTags[i]);
                    if (p)
                        cmsWriteTag(hWrite, kProbeTags[i], p);
                }
            }
            /* Auto-save on close for a write-mode handle. */
            cmsCloseProfile(hWrite);
            remove(nm);
        }
        cmsCloseProfile(hProfile);
        break;
    }
    }

    return 0;
}