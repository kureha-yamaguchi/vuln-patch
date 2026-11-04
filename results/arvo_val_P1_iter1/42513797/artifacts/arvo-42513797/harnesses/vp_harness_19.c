#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   WriteSeqID (via WritePositionTable / Type_ProfileSequenceId_Write) reads
 *   Seq->seq[n] for n in [0, Seq->n), but Seq->n ("Count") and the actual
 *   allocated length of Seq->seq[] can disagree when the profile was parsed
 *   from crafted bytes. The write-side serialization trusts the stored count
 *   with no bound against the allocation, so iterating n yields an OOB read.
 *
 * The already-found crash walked:
 *   cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags -> ... -> WriteSeqID
 * (and a double-free along that file path).
 *
 * This harness routes the SAME input shape into the SAME write region through a
 * DIFFERENT public entry point: cmsSaveProfileToMem (two-pass: size query then
 * real serialization) and cmsSaveProfileToStream. The stack to the faulting
 * frame therefore differs (no file iohandler, no remove()/double-free path).
 *
 * It also adds an [oracle:seqmem] metamorphic check: the two-pass
 * cmsSaveProfileToMem size-query must agree with the actual bytes written.
 * A correct implementation must produce exactly BytesNeeded bytes on the
 * second pass; any disagreement indicates a serialization that counted and
 * wrote different amounts of data (a symptom of the same count/length drift).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Parse the profile straight from memory - same bytes-to-API mapping as the
     * reference harness (no re-encoding, no length prefix). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR ---------------------------------------- */
    /* Touch read-side queries on the parsed object first, so that on the fixed
     * build (where the known crash is gone) we still exercise new functions. */
    (void)cmsGetProfileVersion(hProfile);
    (void)cmsGetProfileContextID(hProfile);

    /* Read a couple of tags to drive parsing of the structured content that the
     * write path will later serialize (e.g. ProfileSequenceId / seq). */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void)cmsReadTag(hProfile, cmsSigGamutTag);
    (void)cmsReadTag(hProfile, cmsSigAToB0Tag);

    char tagBuffer[16];
    (void)cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
    (void)cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);

    /* ---- ANCHOR via a DIFFERENT entry point into the write region ----- */

    /* Pass A: size query (cmsSaveProfileToMem with NULL buffer).
     * This drives SaveTags -> WritePositionTable -> WriteSeqID on a NULL
     * iohandler, a distinct stack from the file path. */
    cmsUInt32Number needed = 0;
    cmsBool okSize = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okSize && needed > 0 && needed < (64u * 1024u * 1024u)) {
        /* Pass B: actual serialization into a sized buffer. */
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number produced = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, mem, &produced);

            /* [oracle:seqmem] The two-pass contract: a correct serializer must
             * write exactly the number of bytes it previously reported it would
             * need. Count/length drift in the position-table writer (the same
             * root cause behind the OOB read) can make these disagree without
             * necessarily tripping ASan. */
            if (okWrite && produced != needed) {
                fprintf(stderr,
                    "[oracle:seqmem] cmsSaveProfileToMem size query (%u) "
                    "disagrees with bytes written (%u)\n",
                    (unsigned)needed, (unsigned)produced);
                abort();
            }

            free(mem);
        }
    }

    /* Also route the same object through cmsSaveProfileToStream, yet another
     * distinct iohandler into the identical write region. */
    {
        char fname[256];
        sprintf(fname, "/tmp/libfuzzer_stream.%d.icc", (int)getpid());
        FILE *fp = fopen(fname, "wb");
        if (fp) {
            (void)cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(fname);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}