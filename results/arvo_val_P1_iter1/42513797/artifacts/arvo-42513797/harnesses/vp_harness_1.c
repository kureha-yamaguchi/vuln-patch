#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stdio.h>
#include <string.h>

/*
 * Root cause under test (OSS-Fuzz / lcms2):
 *   cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write
 *     -> WritePositionTable -> WriteSeqID
 *
 * WriteSeqID reads Seq->seq[n] for n in [0, Seq->n).  Type_ProfileSequenceId_Write
 * feeds WritePositionTable with Count = Seq->n, but the cmsSEQ structure that was
 * populated at read time (e.g. via Type_LUT8_Read / a malformed profile) can have
 * Seq->n larger than the actual number of allocated seq[] entries, so the write
 * path walks past the allocation -> heap-buffer-overflow READ of size 8.
 *
 * The reference harness only reaches the generic read / ReadRawTag paths plus a
 * single blind cmsSaveProfileToFile("random.icc").  To exercise the write/save
 * code in the vulnerable region along *different* paths we:
 *
 *   1) parse the fuzzed bytes as an ICC profile (same bytes->API mapping as the
 *      reference harness: write to a temp file, cmsOpenProfileFromFile),
 *   2) touch tags to force cooking of in-memory objects,
 *   3) drive the profile back out through EVERY public save entry point:
 *        cmsSaveProfileToMem (two-pass: size query then real write),
 *        cmsSaveProfileToStream,
 *        cmsSaveProfileToFile,
 *      each of which funnels through cmsSaveProfileToIOhandler -> SaveTags ->
 *      the Type_*_Write handlers, including Type_ProfileSequenceId_Write.
 *
 * Running the save path three independent ways over the same parsed-but-malformed
 * profile is what probes for siblings: any write handler that trusts an
 * attacker-controllable count (not just the ProfileSequenceId one) can overrun.
 */

static char g_in[256];
static char g_out[256];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes->API mapping as the reference harness: raw bytes -> ICC file. */
    snprintf(g_in, sizeof(g_in), "/tmp/libfuzzer.in.%d.icc", (int)getpid());
    snprintf(g_out, sizeof(g_out), "/tmp/libfuzzer.out.%d.icc", (int)getpid());

    FILE *fp = fopen(g_in, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(g_in, "r");
    if (!hProfile) {
        unlink(g_in);
        return 0;
    }

    /*
     * Force the library to cook in-memory representations of tags so that the
     * save path exercises the real Type_*_Write handlers rather than a blind
     * raw-block copy.  cmsReadTag returns the parsed object (cmsSEQ* for the
     * profile-sequence tags, etc.); we deliberately touch several tags that
     * flow through WritePositionTable / WriteSeqID on write.
     */
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void)cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void)cmsReadTag(hProfile, cmsSigBToA0Tag);
    (void)cmsReadTag(hProfile, cmsSigGamutTag);
    (void)cmsReadTag(hProfile, cmsSigProfileDescriptionTag);

    {
        char tagBuffer[16];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
    }

    /*
     * Path A: cmsSaveProfileToMem.
     * First call with MemPtr == NULL to get the required size (this runs
     * pass #1: _cmsWriteHeader + SaveTags into the NULL iohandler, which is
     * exactly the frame set from the crash report), then a real write into an
     * allocated buffer (pass #1 and pass #2).
     */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number again = needed;
                cmsSaveProfileToMem(hProfile, mem, &again);
                free(mem);
            }
        }
    }

    /*
     * Path B: cmsSaveProfileToStream (a FILE* based iohandler).
     */
    {
        FILE *os = fopen(g_out, "wb");
        if (os) {
            cmsSaveProfileToStream(hProfile, os);
            fclose(os);
        }
    }

    /*
     * Path C: cmsSaveProfileToFile (the exact entry point from the crash stack,
     * cmsSaveProfileToFile -> cmsSaveProfileToIOhandler).
     */
    cmsSaveProfileToFile(hProfile, g_out);

    cmsCloseProfile(hProfile);

    unlink(g_out);
    unlink(g_in);
    return 0;
}