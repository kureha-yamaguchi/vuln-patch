#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL); /* keep noise/abort-free on bad input */
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 132) /* need at least a plausible ICC header */
        return 0;

    ensure_init();

    /*
     * ANCHOR: feed (data,size) to the memory profile opener exactly as the
     * reference harness feeds its file opener -- same bytes, no re-encoding.
     * The recorded PoC (a crafted 'acsp' profile with aliased directory
     * entries pointing at an mft1/mAB body) stays a valid seed: the fuzzer
     * owns the directory offsets, sizes and the LUT body through the raw
     * bytes.  We do NOT splice a synthetic header here because the PoC's
     * own 'acsp' magic and directory layout are precisely what create the
     * TagLinked alias we want to exercise; forcing our own header would
     * destroy that structure.  Instead we EXPLORE around the anchor by
     * driving the cooked tag through the CheckLinking round-trip route.
     */
    cmsHPROFILE h = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!h)
        return 0;

    /*
     * NEW ROUTE (H8 / CheckLinking):
     *   cmsReadTag(AToB1) -> cmsPipelineDup -> stage reshuffle ->
     *   cmsWriteTag(AToB0) -> cmsSaveProfileToMem
     *
     * Reading AToB1 cooks the in-memory tag object (a cmsPipeline from a
     * LUT read).  If the file aliases AToB0/AToB1 (or any sibling) to a
     * shared offset of a different type, the cached object is returned
     * type-confused.  We then re-attach a dup under AToB0 and force the
     * un-hardened SaveTags write path via cmsSaveProfileToMem.
     */

    /* Carve which sibling AToB signatures to drive from the fuzz bytes so
       the fuzzer can explore the full family of link aliases. */
    const cmsTagSignature srcCandidates[] = {
        cmsSigAToB1Tag, cmsSigAToB0Tag, cmsSigAToB2Tag,
        cmsSigBToA0Tag, cmsSigBToA1Tag, cmsSigBToA2Tag,
        cmsSigDToB0Tag, cmsSigDToB1Tag, cmsSigBToD0Tag
    };
    const cmsTagSignature dstCandidates[] = {
        cmsSigAToB0Tag, cmsSigAToB1Tag, cmsSigAToB2Tag,
        cmsSigBToA0Tag, cmsSigBToA1Tag, cmsSigBToA2Tag
    };
    unsigned srcIdx = data[0] % (sizeof(srcCandidates) / sizeof(srcCandidates[0]));
    unsigned dstIdx = data[1] % (sizeof(dstCandidates) / sizeof(dstCandidates[0]));
    cmsTagSignature srcSig = srcCandidates[srcIdx];
    cmsTagSignature dstSig = dstCandidates[dstIdx];

    /* Query the link relation (exercises cmsTagLinkedTo on the parsed
       directory -- a route-in to the cooked/linked tag state). */
    (void) cmsTagLinkedTo(h, srcSig);

    cmsPipeline *pipeline = (cmsPipeline *) cmsReadTag(h, srcSig);

    if (pipeline) {
        cmsPipeline *dup = cmsPipelineDup(pipeline);
        if (dup) {
            /* Mirror CheckLinking's stage reshuffle, which exercises the
               pipeline internals of a possibly type-confused object. */
            cmsStage *stageBegin = NULL, *stageEnd = NULL;

            if (data[2] & 1)
                cmsPipelineUnlinkStage(dup, cmsAT_BEGIN, &stageBegin);
            if (data[2] & 2)
                cmsPipelineUnlinkStage(dup, cmsAT_END, &stageEnd);
            if (stageEnd)
                cmsPipelineInsertStage(dup, cmsAT_END, stageEnd);
            if (stageBegin)
                cmsPipelineInsertStage(dup, cmsAT_BEGIN, stageBegin);

            /* Re-attach under a (possibly different) AToB sibling.  On
               success the library owns 'dup'; on failure we own it. */
            if (cmsWriteTag(h, dstSig, dup)) {
                /* Library took ownership -- do not free dup. */
            } else {
                cmsPipelineFree(dup);
            }
        }
    }

    /*
     * Force the un-hardened save path.  Two-pass SaveTags runs here
     * (NULL handler sizing pass, then the memory handler pass), driving
     * the cooked/linked tag object through SaveTags -> type writer.
     */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(h, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(h, buf, &got);
            free(buf);
        }
    }

    cmsCloseProfile(h);
    return 0;
}