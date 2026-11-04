#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * H4: SaveTags dispatch loop.
 *
 * Root cause: the write handlers SaveTags dispatches to (Type_*_Write)
 * trust counts stored in the in-memory structure that were set during
 * parsing, without cross-checking them against how many elements were
 * actually allocated. SaveTags iterates ALL supported, non-linked,
 * non-raw tags and calls LocalTypeHandler.WritePtr for each one.
 *
 * New route taken by this harness (not covered by prior set):
 *   - cmsGetProfileVersion is used as a real pre-save observation.
 *   - We drive the SAME parsed in-memory profile through cmsSaveProfileToMem
 *     TWICE in different ways:
 *       (a) size-query pass (MemPtr == NULL) to learn BytesNeeded, then
 *       (b) an actual write pass into a buffer we own.
 *     Each cmsSaveProfileToMem call internally runs the two-pass
 *     cmsSaveProfileToIOhandler -> SaveTags dispatch, re-invoking every
 *     count-trusting write handler for every writable tag in the profile.
 *   - We additionally force a re-save after a no-op modify (cmsReadTag on
 *     several supported tag types) so SaveTags walks tags whose in-memory
 *     cooked structures were materialised, exercising more write handlers
 *     than a disk-copy pass would.
 *
 * The fuzzer owns the whole ICC container via cmsOpenProfileFromMem; the
 * recorded PoC (a raw .icc byte blob) maps straight through, same as the
 * reference harness's file path, so it remains a valid seed. We keep that
 * bytes->API mapping (pass the fuzz bytes verbatim as the profile image)
 * and diverge by driving the parsed state through the mem-save routes and
 * a round-trip oracle.
 */

static int g_init = 0;

/* Swallow library error messages so we don't spam / slow the fuzzer. */
static void quiet_log(cmsContext ctx, cmsUInt32Number code, const char* txt)
{
    (void)ctx; (void)code; (void)txt;
}

/* Tags whose handlers trust stored counts; reading them cooks the
 * in-memory structure so SaveTags later dispatches through the real
 * write handlers rather than a blind disk copy. */
static const cmsTagSignature kProbeTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigNamedColor2Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigGamutTag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        cmsSetLogErrorHandler(quiet_log);
        g_init = 1;
    }

    if (size < 128)         /* smaller than any plausible ICC header */
        return 0;

    /* Anchor: feed the fuzz bytes verbatim as an ICC profile image.
     * Same mapping as the reference harness (which wrote them to a file
     * and opened that), so the recorded PoC remains a live seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Real pre-save observation on the new route. */
    cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;

    /* Materialise cooked in-memory structures for several count-trusting
     * tag types, so the subsequent SaveTags dispatch exercises the real
     * Type_*_Write handlers (H4's "several tags of differing types"). */
    size_t ntags = sizeof(kProbeTags) / sizeof(kProbeTags[0]);
    for (size_t t = 0; t < ntags; t++) {
        if (cmsIsTag(hProfile, kProbeTags[t])) {
            /* Force the cooked (non-raw) parse; we never own the result. */
            (void)cmsReadTag(hProfile, kProbeTags[t]);
        }
    }

    /* Route (a): size-query pass. This drives the full two-pass
     * cmsSaveProfileToIOhandler -> SaveTags dispatch over every writable
     * tag, invoking the trusted-count write handlers. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {

        /* Guard against absurd sizes before we allocate. */
        if (needed <= (cmsUInt32Number)(64u * 1024u * 1024u)) {
            void* buf = malloc(needed);
            if (buf) {
                cmsUInt32Number written = needed;

                /* Route (b): actual write pass into a buffer we own. */
                if (cmsSaveProfileToMem(hProfile, buf, &written)) {

                    /* Oracle: a correct writer must not claim it wrote more
                     * bytes than the size it demanded in the query pass.
                     * Any correct implementation satisfies written<=needed. */
                    if (written > needed) {
                        fprintf(stderr,
                            "[oracle:savemem-size] write pass wrote %u > query size %u\n",
                            (unsigned)written, (unsigned)needed);
                        abort();
                    }

                    /* Round-trip: the serialized profile must itself parse.
                     * Re-open and re-save it; drives SaveTags again on a
                     * freshly-parsed instance (re-entrant / second-generation
                     * route into the same dispatch). */
                    cmsHPROFILE hRound =
                        cmsOpenProfileFromMem(buf, written);
                    if (hRound) {
                        cmsUInt32Number needed2 = 0;
                        if (cmsSaveProfileToMem(hRound, NULL, &needed2)) {
                            /* Oracle: a profile we just serialized and
                             * re-parsed should still be serializable.
                             * needed2==0 here would mean the writer emitted
                             * something it cannot round-trip. */
                            if (needed2 == 0) {
                                fprintf(stderr,
                                    "[oracle:roundtrip] re-save of serialized "
                                    "profile reported zero size\n");
                                abort();
                            }
                        }
                        cmsCloseProfile(hRound);
                    }
                }
                free(buf);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}