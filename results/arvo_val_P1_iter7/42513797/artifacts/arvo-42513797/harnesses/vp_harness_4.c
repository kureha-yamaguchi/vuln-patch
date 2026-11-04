#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3: Type_MPEcurve_Write route into WritePositionTable.
 *
 * Root cause under test: a cooked in-memory tag object (a cmsPipeline / MPE
 * element set) is written out by SaveTags using the writer bound to the
 * requesting signature's descriptor, trusting that the object's element count
 * matches the allocation. Type_MPEcurve_Write is the OTHER caller of
 * WritePositionTable (besides Type_ProfileSequenceId_Write) and iterates
 * Count elements over the pipeline/stage allocation. If a 'mpet'-type tag is
 * parsed into a pipeline whose interior counts disagree with its allocation,
 * the write-side position table over-reads the same way.
 *
 * Route (new, not yet exercised by this set):
 *   cmsOpenProfileFromMem(data,size)  -- in-memory, not temp file
 *   cmsReadTag(cmsSigDToB0Tag)        -- cook the multiProcessElement pipeline
 *   cmsWriteTag(... re-attach ...)    -- NEW public API, not called by others
 *   cmsSaveProfileToStream(...)       -- NEW save entry point, not called by others
 *
 * Anchor preservation: the PoC bytes are passed verbatim to the in-memory
 * profile opener (no re-encoding, no length prefix). The fuzzer owns the tag
 * directory, the 'mpet' body and all interior counts through its mutations of
 * the raw ICC bytes.
 */

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        /* lcms2 initialises lazily; nothing mandatory here, but keep the
           one-shot hook for future global setup. */
        done = 1;
    }
}

/* Tags whose cooked type is a cmsPipeline / MPE element set. Driving
   cmsReadTag on these forces Type_MPE* / Type_LUT* parsing to build a
   pipeline object that SaveTags later hands to a position-table writer. */
static const cmsTagSignature kPipelineTags[] = {
    cmsSigDToB0Tag,
    cmsSigDToB1Tag,
    cmsSigDToB2Tag,
    cmsSigDToB3Tag,
    cmsSigBToD0Tag,
    cmsSigBToD1Tag,
    cmsSigBToD2Tag,
    cmsSigBToD3Tag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigBToA1Tag,
    cmsSigBToA2Tag,
    cmsSigGamutTag,
    cmsSigPreview0Tag,
    cmsSigPreview1Tag,
    cmsSigPreview2Tag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    ensure_init();

    /* Keep the PoC's bytes-to-API mapping: feed the raw ICC image to the
       in-memory opener exactly as the reference harness feeds the file. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook every pipeline-bearing tag so that TagPtrs[] holds live cmsPipeline
       / MPE objects. This is the "cache the tag in memory" step that the
       save-side type-confusion depends on. The first byte selects a primary
       target so the fuzzer can steer which signature gets cooked first (order
       matters: the aliased/cached tag must be cooked before save). */
    const unsigned n = (unsigned)(sizeof(kPipelineTags) / sizeof(kPipelineTags[0]));
    unsigned start = data[0] % n;

    for (unsigned k = 0; k < n; k++) {
        cmsTagSignature sig = kPipelineTags[(start + k) % n];
        void *p = cmsReadTag(hProfile, sig);

        /* If a pipeline came back, re-attach it under the same signature.
           cmsWriteTag re-stores the cooked object (TagPtrs[i] set, not raw),
           forcing SaveTags down the DecideType / WritePtr branch rather than
           the blind-copy branch -- i.e. straight into the MPE/position-table
           writers. This is the new route no other harness in the set takes. */
        if (p != NULL) {
            cmsWriteTag(hProfile, sig, p);
        }
    }

    /* Also touch a couple of raw reads so mutations that corrupt the directory
       still exercise the raw path without derailing the pipeline cooking. */
    {
        char tmp[8];
        cmsReadRawTag(hProfile, kPipelineTags[start], tmp, (cmsUInt32Number)sizeof(tmp));
    }

    /* NEW save entry point for this set: cmsSaveProfileToStream. It funnels
       through cmsSaveProfileToIOhandler -> SaveTags -> (MPE writer) ->
       WritePositionTable, which is the Type_MPEcurve_Write sibling site.
       Use an in-memory stream so no temp file is needed and per-input work
       stays small. */
    {
        char membuf[4096];
        FILE *fp = fmemopen(membuf, sizeof(membuf), "wb");
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
        }
    }

    /* Second save path to vary the IOhandler kind over the same cooked state:
       cmsSaveProfileToMem (sizing pass + write pass). Cross-checks the same
       writers against a different handler, catching count/allocation
       mismatches that only manifest when UsedSpace is tracked. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (16u << 20)) {
            void *out = malloc(needed);
            if (out) {
                cmsSaveProfileToMem(hProfile, out, &needed);
                free(out);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}