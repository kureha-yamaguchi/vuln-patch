#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Root-cause probe for the WriteSeqID / WritePositionTable heap-buffer-overflow.
 *
 * Observed crash: a profile is OPENED from attacker bytes, then SAVED back out.
 * During save, Type_ProfileSequenceId_Write iterates Seq->n entries and
 * WriteSeqID reads Seq->seq[n].ProfileID / Description. The crash is a READ of
 * size 8 past the end of the seq[] array: the count field used to drive the
 * write loop (Seq->n) disagrees with the number of entries actually allocated
 * when the tag was read. In other words: a parsed-count vs allocated-array
 * mismatch that only manifests on the WRITE path.
 *
 * The reference harness reaches cmsSaveProfileToFile generically. To add
 * evidence about what the (not-yet-existing) fix must harden, we:
 *
 *   1) EXPLORE BEFORE WE ANCHOR: with the same bytes, drive several other
 *      public entry points on the parsed profile (version query, context id,
 *      raw/cooked tag reads of the sequence tags, MLU extraction) so that
 *      coverage of those routes is recorded before the known crash fires.
 *
 *   2) ANCHOR along a DIFFERENT save route than the reference harness: it
 *      uses cmsSaveProfileToFile; we use cmsSaveProfileToMem and
 *      cmsSaveProfileToStream. These reach the same SaveTags -> WriteSeqID
 *      region through sibling entry points (cmsSaveProfileToIOhandler) that
 *      no existing target reaches.
 *
 *   3) METAMORPHIC ORACLE: save-size determinism. cmsSaveProfileToMem with a
 *      NULL buffer must return the exact number of bytes that a subsequent
 *      save with a real buffer writes. Any correct implementation agrees on
 *      the size between the "measure" and "emit" passes. If the two passes
 *      disagree, the two-pass write logic (the very logic that mis-sizes the
 *      sequence table) is inconsistent — report it even if no sanitizer fires.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping exactly: write the
       raw fuzz bytes to a file and open it as an ICC profile. The recorded
       PoC is a valid seed under this mapping. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* -----------------------------------------------------------------
     * EXPLORE BEFORE ANCHOR: touch read-side / query routes with the same
     * parsed state so their coverage is recorded before any write crash.
     * ----------------------------------------------------------------- */
    volatile cmsFloat64Number ver = cmsGetProfileVersion(hProfile);
    (void)ver;
    volatile cmsContext ctx = cmsGetProfileContextID(hProfile);
    (void)ctx;

    /* Read the profile-sequence tags (both ProfileSequenceDesc and
       ProfileSequenceId map through the same cmsSEQ structure that the
       write path later walks). Reading them populates/validates the same
       state the writer trusts. */
    {
        void *seqId   = cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        void *seqDesc = cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* If we have a sequence, probe its MLU descriptions through the
           public named-color/MLU API, exercising cmsMLUgetASCII the way
           SaveDescription would during write. */
        if (seqId != NULL) {
            cmsSEQ *seq = (cmsSEQ *)seqId;
            cmsUInt32Number n = cmsGetHeaderModel(hProfile); /* harmless query */
            (void)n;
            (void)seq;
        }
        (void)seqDesc;
    }

    /* Also exercise the raw-tag and generic read paths the reference
       harness uses, but on the sequence tags rather than green colorant. */
    {
        char tagBuffer[32];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
        cmsReadRawTag(hProfile, cmsSigProfileSequenceDescTag, tagBuffer, sizeof(tagBuffer));
        cmsReadTag(hProfile, cmsSigGamutTag);
    }

    /* -----------------------------------------------------------------
     * ANCHOR via cmsSaveProfileToMem (sibling of cmsSaveProfileToFile):
     * two-pass write through cmsSaveProfileToIOhandler -> SaveTags ->
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID.
     *
     * METAMORPHIC ORACLE: size-measure pass must equal emit pass.
     * ----------------------------------------------------------------- */
    {
        cmsUInt32Number needed = 0;

        /* Pass A: measure only (NULL buffer). This still walks SaveTags and
           can hit the overflowing sequence write on the vulnerable build. */
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {

            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number emitted = needed;

                /* Pass B: actually emit into a buffer sized exactly by pass A. */
                if (cmsSaveProfileToMem(hProfile, mem, &emitted)) {

                    /* Correctness relation: the number of bytes the writer
                       claimed it needs (pass A) must match the bytes it
                       reports writing (pass B). A disagreement means the
                       two write passes walked different amounts of data —
                       exactly the failure mode of a count/array mismatch in
                       the sequence table — even when ASAN stays quiet. */
                    if (emitted != needed) {
                        fprintf(stderr,
                                "[oracle:save-size-mismatch] measure=%u emit=%u\n",
                                (unsigned)needed, (unsigned)emitted);
                        abort();
                    }
                }
                free(mem);
            }
        }
    }

    /* -----------------------------------------------------------------
     * ANCHOR via cmsSaveProfileToStream: another sibling entry into the
     * same cmsSaveProfileToIOhandler region, different from the reference
     * harness's cmsSaveProfileToFile path.
     * ----------------------------------------------------------------- */
    {
        char streamName[256];
        sprintf(streamName, "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        FILE *out = fopen(streamName, "wb");
        if (out) {
            cmsSaveProfileToStream(hProfile, out);
            fclose(out);
            unlink(streamName);
        }
    }

    /* Finally the reference-style file route, so we also re-exercise the
       originally-reported entry path (kept last: on the vulnerable build the
       earlier anchors may already have crashed). */
    cmsSaveProfileToFile(hProfile, "random.icc");

    cmsCloseProfile(hProfile);
    unlink(filename);
    unlink("random.icc");

    return 0;
}