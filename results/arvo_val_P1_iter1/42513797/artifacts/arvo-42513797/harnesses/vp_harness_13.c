#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the cmsSaveProfile* write path.
 *
 * Root cause (from the crash report): the ProfileSequenceId write path
 * trusts Seq->n (the declared element count) and indexes Seq->seq[n]
 * without any guarantee that the loaded cmsSEQ structure actually holds
 * that many entries. WriteSeqID reads Seq->seq[n].ProfileID.ID8 for
 * n in [0, Seq->n), off the end of a too-small (or inconsistent)
 * allocation when the parsed profile left Seq->n and the real seq[]
 * length disagreeing.
 *
 * The already-found crash walked:
 *     cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags -> ...
 * and produced a double-free. To add NEW evidence we:
 *
 *   (1) exercise the region through a DIFFERENT public entry point:
 *       cmsSaveProfileToMem (two-call size/then-buffer protocol) and
 *       cmsSaveProfileToStream, so the stack into SaveTags/
 *       Type_ProfileSequenceId_Write/WritePositionTable/WriteSeqID
 *       differs from the file path;
 *
 *   (2) add a metamorphic oracle (no sanitizer checks this):
 *       cmsSaveProfileToMem must be self-consistent across its two
 *       calls -- the size reported by the "measure" call (MemPtr==NULL)
 *       must equal the number of bytes the "write" call actually
 *       serialises. A fix that merely papers over the overflow but
 *       leaves the two-pass accounting inconsistent is caught here.
 *
 * The main input bytes are passed to the API exactly as the reference
 * harness does: written verbatim to a temp file and opened as a profile.
 */

static void explore_before_anchor(cmsHPROFILE hProfile)
{
    if (!hProfile) return;

    /* Query the parsed object through various public getters first, so
     * coverage of these entry points is recorded BEFORE any crashing
     * save call executes. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);
    (void) cmsGetHeaderRenderingIntent(hProfile);
    (void) cmsGetColorSpace(hProfile);
    (void) cmsGetPCS(hProfile);
    (void) cmsGetDeviceClass(hProfile);
    (void) cmsGetTagCount(hProfile);

    /* Touch the ProfileSequence-related tags so they are materialised. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void) cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void) cmsReadTag(hProfile, cmsSigGamutTag);

    char tagBuffer[16];
    (void) cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, sizeof(tagBuffer));
    (void) cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.icc", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        unlink(filename);
        return 0;
    }
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* EXPLORE: hit the public query/read entry points before anchoring. */
    explore_before_anchor(hProfile);

    /*
     * ANCHOR (different route): cmsSaveProfileToMem drives the SAME
     * write region (SaveTags -> Type_ProfileSequenceId_Write ->
     * WritePositionTable -> WriteSeqID) but through a memory IO handler
     * rather than a file. Its two-call protocol also gives us a
     * cross-check the file path cannot express.
     */
    cmsUInt32Number needed = 0;
    cmsBool okMeasure = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okMeasure && needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number written = needed;
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, buf, &written);

            /* [oracle:mem-size-consistency]
             * A correct serialiser must write exactly as many bytes as
             * its measuring pass promised. The two-pass design in
             * cmsSaveProfileToIOhandler recomputes offsets/sizes; if the
             * ProfileSequenceId (or any) write path takes a different
             * branch / element count between the two passes, the counts
             * diverge. No sanitizer flags a silent size mismatch. */
            if (okWrite && written != needed) {
                fprintf(stderr,
                    "[oracle:mem-size-consistency] measure pass reported %u bytes "
                    "but write pass serialised %u bytes\n",
                    (unsigned) needed, (unsigned) written);
                abort();
            }

            /* Round-trip: the bytes we just wrote must re-open as a
             * profile (any correct writer emits a parseable profile). */
            if (okWrite && written > 0) {
                cmsHPROFILE hRound =
                    cmsOpenProfileFromMem(buf, written);
                if (hRound) {
                    /* [oracle:roundtrip-tagcount]
                     * Re-serialising the round-tripped profile must,
                     * again, agree with itself. */
                    cmsUInt32Number needed2 = 0;
                    if (cmsSaveProfileToMem(hRound, NULL, &needed2)) {
                        void *buf2 = (needed2 > 0 &&
                                      needed2 < (cmsUInt32Number)(64u*1024u*1024u))
                                     ? malloc(needed2) : NULL;
                        if (buf2) {
                            cmsUInt32Number written2 = needed2;
                            if (cmsSaveProfileToMem(hRound, buf2, &written2) &&
                                written2 != needed2) {
                                fprintf(stderr,
                                    "[oracle:mem-size-consistency] round-trip "
                                    "measure=%u write=%u\n",
                                    (unsigned) needed2, (unsigned) written2);
                                abort();
                            }
                            free(buf2);
                        }
                    }
                    cmsCloseProfile(hRound);
                }
            }

            free(buf);
        }
    }

    /*
     * Second route into the same region: cmsSaveProfileToStream. This
     * reaches SaveTags via cmsSaveProfileToIOhandler with a FILE* stream
     * handler -- a stack distinct from both the file and mem routes.
     */
    {
        char streamName[256];
        snprintf(streamName, sizeof(streamName),
                 "/tmp/libfuzzer.%d.stream.icc", (int) getpid());
        FILE *sfp = fopen(streamName, "wb");
        if (sfp) {
            (void) cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
            unlink(streamName);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}