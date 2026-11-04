#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study: the profile WRITE path
 *   cmsSaveProfileTo* -> cmsSaveProfileToIOhandler -> SaveTags
 *     -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
 * reads Seq->seq[n] for n in [0, Seq->n) where Seq->n was taken from a
 * crafted/parsed tag, but the backing seq[] array was sized differently
 * (allocated during Read). The write loop trusts the count field without
 * bounding it to the real allocation -> heap-buffer-overflow READ.
 *
 * The reference harness reaches this through cmsOpenProfileFromFile +
 * cmsSaveProfileToFile. To open a DIFFERENT route into the same region we
 * open the profile from memory (cmsOpenProfileFromMem) and drive the save
 * through cmsSaveProfileToMem / cmsSaveProfileToStream — the memory- and
 * stream-based entry points into cmsSaveProfileToIOhandler, which no
 * accepted harness exercises together with a mem-opened profile.
 *
 * PoC byte mapping preserved: the raw (data,size) buffer is handed straight
 * to the profile-open call with no prefix, no length field, no re-encoding —
 * exactly as the reference harness feeds the file it just wrote.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the profile directly from the fuzzed bytes (unchanged mapping). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a tag so the profile's internal structures get materialised,
       mirroring the reference harness' cmsReadTag call before saving. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* ---- Route 1: save to memory (sizing pass only). ----
       cmsSaveProfileToMem with a NULL buffer performs the full pass #1
       (SaveTags on the NULL IO handler), driving the exact same write
       callbacks (Type_ProfileSequenceId_Write -> WritePositionTable ->
       WriteSeqID) that the crash stack names. */
    cmsUInt32Number needed1 = 0;
    cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &needed1);

    /* ---- Route 2: actually serialise into a real buffer. ----
       This runs pass #2 as well (io != NULL branch of
       cmsSaveProfileToIOhandler -> SetLinks -> SaveTags), a path the
       sizing-only call does not take. */
    if (ok1 && needed1 > 0 && needed1 < (64u * 1024u * 1024u)) {
        void *buf = malloc(needed1);
        if (buf) {
            cmsUInt32Number needed2 = needed1;
            cmsBool ok2 = cmsSaveProfileToMem(hProfile, buf, &needed2);

            /* Oracle: a correct two-pass serialiser must produce exactly the
               number of bytes it promised in the sizing pass. If the second
               (buffer-backed) pass reports a different length than the first
               (sizing) pass for the same unmodified profile, the write path
               is internally inconsistent — a sign the count/offset tables
               driven by WritePositionTable disagree between passes, the same
               class of trust-the-count bug behind the known overflow. */
            if (ok2 && needed2 != needed1) {
                fprintf(stderr,
                    "[oracle:save-mem-size-mismatch] pass1=%u pass2=%u\n",
                    (unsigned)needed1, (unsigned)needed2);
                abort();
            }

            free(buf);
        }
    }

    /* ---- Route 3: stream-based save, the third public entry point into
       cmsSaveProfileToIOhandler, over the same parsed profile. ---- */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.out.icc",
                 (int)getpid());
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(filename);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}