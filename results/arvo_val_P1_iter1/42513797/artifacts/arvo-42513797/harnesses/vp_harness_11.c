#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Sibling-bug harness for the cmsSaveProfile* save path (WriteSeqID /
 * WritePositionTable / Type_ProfileSequenceId_Write root cause).
 *
 * The original reachable crash was a double-free found via
 * cmsSaveProfileToFile. To add NEW evidence rather than re-walking that
 * same stack, this harness:
 *
 *   1) EXPLORES BEFORE ANCHORING: it opens the parsed profile and drives
 *      a number of query/read entry points that no existing target
 *      exercises on this input (version, context, raw/typed tag reads,
 *      MLU getters), building function coverage ahead of any save call.
 *
 *   2) Routes the SAME input shape into the touched save region through a
 *      DIFFERENT entry point than the PoC's cmsSaveProfileToFile, namely
 *      cmsSaveProfileToMem (the two-pass size/serialize path) and
 *      cmsSaveProfileToStream. This yields a distinct stack to the fault.
 *
 *   3) Adds a metamorphic / consistency ORACLE that no sanitizer performs:
 *      cmsSaveProfileToMem must report a consistent required size between
 *      its size-query pass (MemPtr==NULL) and its actual serialize pass.
 *      If the two disagree the buffer sizing contract is violated — the
 *      very class of assumption WritePositionTable relies on when it
 *      pre-writes a fake directory and later seeks back to fill it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR: query/read entry points ---- */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);

    {
        char tagBuffer[64];
        /* drive raw and typed tag reads on a few plausible tags so that
           the ProfileSequenceId / MLU / description handlers get read into
           memory before we ask the library to write them back out. */
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
        cmsReadRawTag(hProfile, cmsSigProfileDescriptionTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

        void *seqTag = cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        (void) seqTag;

        /* If a description MLU is present, exercise the MLU getters that
           SaveDescription-reachable code also walks. */
        cmsMLU *mlu = (cmsMLU *) cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        if (mlu) {
            char ascii[128];
            wchar_t wide[64];
            cmsMLUgetASCII(mlu, "en", "US", ascii, sizeof(ascii));
            cmsMLUgetWide(mlu, "en", "US", wide, sizeof(wide));
            cmsMLUgetASCII(mlu, cmsNoLanguage, cmsNoCountry, ascii, sizeof(ascii));
        }
    }

    /* ---- ANCHOR via a DIFFERENT entry: cmsSaveProfileToMem ----
     * This drives SaveTags -> Type_ProfileSequenceId_Write ->
     * WritePositionTable -> WriteSeqID through the memory serializer
     * instead of the file path used by the recorded PoC, giving a
     * distinct stack to any fault in the region.
     *
     * It also supports a sizing-consistency oracle: the size-query pass
     * (MemPtr == NULL) and the serialize pass must agree on the byte count.
     */
    {
        cmsUInt32Number needed1 = 0;
        cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &needed1);

        if (ok1 && needed1 > 0 && needed1 < (64u * 1024u * 1024u)) {
            void *buf = malloc(needed1);
            if (buf) {
                cmsUInt32Number needed2 = needed1;
                cmsBool ok2 = cmsSaveProfileToMem(hProfile, buf, &needed2);

                if (ok2) {
                    /* ORACLE: the byte count the serializer actually used
                       must not exceed the buffer we were told to allocate.
                       A disagreement means the position-table offset/size
                       bookkeeping produced an inconsistent length — the
                       same bookkeeping WritePositionTable seeks back into. */
                    if (needed2 > needed1) {
                        fprintf(stderr,
                            "[oracle:save-mem-size-mismatch] "
                            "query reported %u bytes but serialize used %u\n",
                            (unsigned) needed1, (unsigned) needed2);
                        abort();
                    }
                }
                free(buf);
            }
        }
    }

    /* ---- Secondary anchor: stream path (yet another distinct stack) ---- */
    {
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", getpid());
        FILE *sfp = fopen(streamname, "wb");
        if (sfp) {
            cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
            unlink(streamname);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}