#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

static void init_once(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL);  /* silence noise, keep speed */
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_once();

    /* --- Anchor: preserve the reference harness byte-to-API mapping exactly.
     * It writes the raw bytes to a file and opens via cmsOpenProfileFromFile.
     * The recorded PoC was shaped for exactly this path, so keep it verbatim. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* ====================================================================
     * NEW ROUTE (H8: CheckLinking): round-trip a cooked tag through
     * cmsReadTag -> cmsPipelineDup -> cmsWriteTag -> cmsSaveProfileTo*.
     * This drives the same parsed, possibly type-confused in-memory tag
     * back out the un-hardened write path via API calls the accepted set
     * does not make (cmsPipelineDup, cmsLinkTag, cmsTagLinkedTo,
     * cmsPipelineUnlinkStage/InsertStage, cmsGetTagCount, cmsGetTagSignature).
     * We open a SEPARATE write-capable handle for this so we don't disturb
     * the anchored read handle used below. */
    {
        cmsHPROFILE hw = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hw) {
            /* Walk the directory so cooked/linked tags get realised. */
            cmsUInt32Number n = cmsGetTagCount(hw);
            cmsUInt32Number i;
            if (n > 64) n = 64;  /* keep per-input work small */

            /* Model CheckLinking: cook AToB1 then dup/relink into AToB0. */
            cmsPipeline *pipeline =
                (cmsPipeline *) cmsReadTag(hw, cmsSigAToB1Tag);

            if (pipeline != NULL) {
                cmsPipeline *dup = cmsPipelineDup(pipeline);
                if (dup != NULL) {
                    cmsStage *stageBegin = NULL, *stageEnd = NULL;

                    /* These may be no-ops or reorder depending on contents;
                     * drive the same object through them. */
                    cmsPipelineUnlinkStage(dup, cmsAT_BEGIN, &stageBegin);
                    cmsPipelineUnlinkStage(dup, cmsAT_END,   &stageEnd);
                    if (stageEnd)   cmsPipelineInsertStage(dup, cmsAT_END,   stageEnd);
                    if (stageBegin) cmsPipelineInsertStage(dup, cmsAT_BEGIN, stageBegin);

                    /* Re-attach the (possibly type-confused) object under a
                     * signature whose descriptor/type may not match. */
                    cmsWriteTag(hw, cmsSigAToB0Tag, dup);
                    cmsPipelineFree(dup);
                }
            }

            /* Also attempt an explicit link so the write path exercises the
             * SetLinks / linked-tag branch during save (new relative to set). */
            cmsLinkTag(hw, cmsSigAToB2Tag, cmsSigAToB0Tag);
            (void) cmsTagLinkedTo(hw, cmsSigAToB2Tag);

            /* Touch remaining directory entries so cached objects exist for
             * the save pass to walk (type confusion is realised on read). */
            for (i = 0; i < n; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hw, i);
                if (sig != (cmsTagSignature)0)
                    cmsReadTag(hw, sig);
            }

            /* New save entry points not exercised by the file anchor:
             * cmsSaveProfileToMem (runs SaveTags twice: NULL + mem handler)
             * drives the same un-hardened write path (H2). */
            cmsUInt32Number needed = 0;
            if (cmsSaveProfileToMem(hw, NULL, &needed) && needed > 0 &&
                needed < (16u * 1024u * 1024u)) {
                void *mem = malloc(needed);
                if (mem) {
                    cmsSaveProfileToMem(hw, mem, &needed);
                    free(mem);
                }
            }

            cmsCloseProfile(hw);
        }
    }

    /* ====================================================================
     * ANCHOR save: reproduce the exact reference-harness tail so the PoC
     * still reaches SaveTags -> ...-> WriteSeqID through the file path on
     * the vulnerable build, and so the fixed build can explore from here. */
    {
        cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
        if (hProfile) {
            char tagBuffer[4];

            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

            /* Cook the aliased tag first so the cached type-confused object
             * is taken on the save path (as in the recorded PoC). */
            cmsReadTag(hProfile, cmsSigGamutTag);
            cmsReadTag(hProfile, cmsSigAToB0Tag);
            cmsReadTag(hProfile, cmsSigAToB1Tag);
            cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

            cmsSaveProfileToFile(hProfile, "random.icc");

            cmsCloseProfile(hProfile);
        }
    }

    unlink(filename);
    return 0;
}